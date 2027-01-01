# Rows that go with another row

When a user deletes a project, its tasks and their comments must go too. A
reference that declares `follows: true` does this: the row goes with the row that
it names. This guide is for the author of a service, for the author of its
client, and for its operator. For rows that are in rows of the same entity, such
as folders in folders, see [Trees](trees.md).

With no `follows`, a delete of a row that another row refers to is refused with
409 `reference.in_use`. This stays the default, because a delete of many rows must
be the choice of the author.

## Declare the rows that follow

Here the tasks go with their project, and the comments go with their task:

```yaml
entities:
  - name: Project
    resource_type: project
    permissions: {create: public, read: view, list: view, delete: remove}
    public_reasons: {create: a new project has no resource to decide on before it exists}
    fields:
      - {name: name, type: string, min_length: 1, max_length: 255}
  - name: Task
    resource_type: task
    permissions: {create: public, read: view, list: view, delete: remove}
    public_reasons: {create: a new task is decided on add of its project through the reference}
    references:
      project_id: {relation: project, permission: add, follows: true}
    fields:
      - {name: project_id, type: ref, to: Project}
      - {name: name, type: string, min_length: 1, max_length: 255}
  - name: Comment
    resource_type: comment
    permissions: {create: public, read: view, list: view, delete: remove}
    public_reasons: {create: a new comment is decided on add of its task through the reference}
    references:
      task_id: {relation: task, permission: add, follows: true}
    fields:
      - {name: task_id, type: ref, to: Task}
      - {name: text, type: string, min_length: 1, max_length: 4000}
```

The delete asks for the permission on the project alone. So the schema must prove
that who may delete the project may delete each task. Write the delete permission
of the task as a union with the one of its project:

```
definition task {
	relation project: project
	permission remove = project->remove
}
```

`stego validate` refuses `follows` when the delete would not be safe. Each fault
names the cause and what to change. These are the rules:

| Rule | Reason |
|---|---|
| The schema proves the delete permission, as above | No caller deletes a row that they may not delete |
| Each other reference to an entity with a resource type follows too | A booking of a room and of a customer must not go with the room when nobody asked the customer |
| An entity with no resource type has no other reference with a permission | Each of its rows is decided on both rows. Who may delete an item of a catalog must not take a line out of the order of another person. See [Rows with no resource type](#rows-with-no-resource-type) |
| Each reference to the entity follows too | A row that stays would hold the row in its table |
| No reference of the entity to itself, but the parent of a tree | Another row of the entity would hold the row in its table. See [Link two rows that follow](#link-two-rows-that-follow) |
| At most 3 references in one way, and no circle | The reads stay fast, and the delete ends |
| No ledger, and no row without a tenant | A delete takes the rows of one tenant, and it never takes an entry of a ledger |
| No slot `before_delete`, `after_delete` or `on_entity_changed` on the entity | No slot runs for a row that goes with another one. Use a worker that takes the change event |
| A collection, a command or a worker writes the entity | The service has the code that deletes a row only then |

### Rows with no resource type

An entity with no resource type has no permission of its own: each row is decided on
the rows that it names. With one reference, such as the checks of a task, it may
follow, and the schema needs no proof.

With a second reference that has a permission, `follows` is refused. The line of an
order that also names an item is such a row: a right on the item proves nothing for the
order. Choose one of these:

- Leave `follows` out. Then the item is not deleted while a line names it.
- Give the line a resource type, and let both references follow. Its delete
  permission then says who may take a line away, as in `permission remove =
  order->remove + item->remove`. With it, who may delete the item also takes its lines
  out of all orders. So write it only when you want that.

### Link two rows that follow

A task of a project cannot name another task, such as the one that it duplicates.
Any person who may see that task could name it, and then it would stay in its table
when its project is deleted. Give the link an entity of its own, which follows both
tasks. The link then goes with the first of the two tasks that is deleted, and the
other task stays:

```yaml
  - name: Duplicate
    resource_type: duplicate
    permissions: {read: view, list: view, delete: remove}
    references:
      task_id: {relation: task, permission: edit, follows: true}
      of_id: {relation: of, permission: view, follows: true}
    fields:
      - {name: task_id, type: ref, to: Task}
      - {name: of_id, type: ref, to: Task}
```

Its delete permission is the union of both: `permission remove = task->remove +
of->remove`. So who may delete one of the tasks may delete the link.

**A tree can follow.** The folders of a project are a tree, and they go with the
project. Hold the parent in the project: `within: project_id`. The papers in a
folder can follow the folder in the same way.

## What a delete does

From the answer of the delete, the row and each row that follows it are not found.
This holds for each read, list, count, search, download and write, and also for a
caller who has a share on one of these rows. A write that names such a row gets
404 too.

The number of rows has no limit, and the answer does not wait for them. A worker
deletes them after the answer, in steps of at most 200 rows. Each row gets its own
audit row, with the person who deleted the first one, and its own change event.

Two things come back only when the worker deleted the row:

- a unique value of the row, such as a code that another row wants to use
- the space of its files

A delete is refused with 409 `reference.in_use`, and then it changes nothing, when
a row refers to it that does not follow it, such as an invoice of the project. This
holds also for a project that names another project, such as the one it was copied
from.

## Follows and the trash

When the row has a [trash](trash-and-archive.md), the rows that follow it go to the trash
with it and come back with it. They are deleted when it leaves the trash for good. The
schema must then also prove the permission of `trash`, in the same way as the one of
`delete`. See [Declare them](trash-and-archive.md#declare-them). The archive does not
reach the rows that follow.

## Run a service with such rows

The removal uses the worker, the outbox destination and the steps of the removal
in a tree. When a removal cannot end, do what [Run a service with a
tree](trees.md#run-a-service-with-a-tree) tells. To see each removal that is open,
read the marked rows:

```sql
SELECT id, removed_at FROM projects WHERE removed_at IS NOT NULL;
```

A project with 10,000 tasks and 40,000 comments was deleted in a test on one
machine. The answer came in 20 ms, and the worker deleted the 50,000 rows in
about 2 minutes. A create by another caller took at most 0.3 seconds at that time.

**Note:** Another service can ask SpiceDB itself about a row. SpiceDB holds the
relationships of a row until the worker deleted the row and the clean-up ran. Until
then that service gets the old answer for a row that is already gone here. So let
it read the row from this service, or let it take the change event of the delete.

## Add it to a service with rows

When the tables have rows, a reference gets `follows: true` with a step of the
kind `follows` (see [Follows steps](schema-changes.md#follows-steps)). A new
entity or a new reference needs no such step: the step that adds it does the work.

## Switch it off again

To take `follows` off a reference takes two releases, with a step of the kind
`unfollows` (see [Unfollows steps](schema-changes.md#unfollows-steps)). In the
first one, a delete of a project with tasks is refused again. In the second one,
`follows: true` goes. `stego compat` refuses a change that takes it away at once,
and names the step to declare.

To drop an entity whose rows follow, switch it off first, and drop the entity in the
release after the second one.
