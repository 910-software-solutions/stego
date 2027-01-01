# Schema changes

After the first release of a service, its tables can have rows. STEGO cannot
count rows, so it takes each table of the base as a table with rows. A table
with rows changes only by a declared schema change, one phase for each
release.

## Declare a schema change

A schema change has an ID, a kind and the entity and the field it changes.
The kinds are `add`, `retype`, `require`, `drop`, `unique`, `relax`, `within`,
`seal`, `relate`, `index`, `tree`, `follows`, `unfollows`, `trash`, `archive`, `untrash` and
`unarchive`. The schema history puts the steps of the changes in order. A step moves one change
to `expand` or to `contract`.

```yaml
schema_changes:
  - {id: note-rank-retype, kind: retype, entity: Note, field: rank, from: int64, conversion: int64_to_text, inverse_conversion: text_to_int64}
schema_history:
  - {change: note-rank-retype, phase: expand}
```

The release with the expand step adds. The release after it, with the contract
step, removes what only the old release needed. The declaration keeps every
schema change, also a finished one.

A schema change does not change the name of a field in the API of the service:
a retype changes the type of the field in the API and keeps its name
(ST-GEN-UC12-R04). A new name comes from the declaration alone, and the API
serves it beside the old one. See
[Give a field or an entity a new name](#give-a-field-or-an-entity-a-new-name).

Generation does not retype a field yet when another part of the declaration
names it and STEGO does not map that name to the new column. These parts are:
a reference (`references`, or a field of type `ref`), a `unique_composite`, an
invariant, and the `scope`, the `implicit` fields or the `upsert_key` of a
collection. From rest-crud 3.264.0, `patchable` does not stop a retype: the
patch request takes the field by its name, as the create and the update do.
`stego validate` and `stego plan` refuse such a change. The fault names the entity, the field
and the part that names it, such as `the entity Cart: generation does not
retype the field customer_ref yet, because the collection carts names it by
its declared name`. Keep the type of such a field for now.

### Give a field or an entity a new name

This holds for the service, an entity, a field, a command, a query, a worker and
a controller. Change the name, and write the first name as `id` on the same line. This is
not a schema change. No table, no column and no value changes, and both
releases can run at one time (ST-DECL-INV125):

```yaml
name: store
id: shop
entities:
  - name: Client
    id: Customer
    old_names: [{name: Customer, last_version: 1}]
    fields:
      - name: surname
        id: last_name
        old_names: [{name: last_name, last_version: 1}]
        type: string
```

The `id` is the permanent ID. Everything that STEGO stores goes by it: the
table, the column, the seal of a `secret` field, the permissions in SpiceDB,
the audit and the change events. A thing with no `id` has its name as the ID,
so add the line only when you give it a new name. This works also for a
`secret` field.

A command, a query, a worker and a controller take the line in the same way:

```yaml
workers:
  - {name: write-to-people, id: send-mail, trigger: consumes mail, writes: [Order], fill: send-mail}
```

The waiting messages of the worker, its lease, its audit and its relation
`worker_send_mail` in SpiceDB go by the ID, so the worker goes on with its work
under the new name. The four kinds share one scope: no two of them have one ID.

Each other thing with a name takes the line too:

```yaml
collections:
  clients: {id: customers, entity: Client, operations: [read, list]}
subscriptions:
  - {name: orders-in, id: shop-orders, source: shop, events: [shop.order.created]}
commands:
  - {name: place-order, writes: [Order], fill: place-order, effects: [{name: greet, id: welcome, destination: letters}]}
workers:
  - {name: send-mail, trigger: consumes letters, destination_id: mail, writes: [Order], fill: send-mail}
invariants:
  - {name: single_order, id: one_open_order, kind: unique, on: Order, by: [client_id], where: state = 'open'}
```

- **A destination** has its line where it is declared. For a destination that a
  worker consumes, this is the `destination_id` of the worker, because the `id`
  there is the ID of the worker. For an item of the setting `destinations` of a
  component, it is the `id` of the item. The effects name the destination.
- **An effect** is one thing, also when more than one command or worker stages
  it. Write the same `id` on each of its lines.
- **A ledger** takes the line on an account, and on a transfer code as
  `{name: refill, id: top_up}`.

What waits in the queue, the key by which a partner knows a repeated message,
the index of an invariant and the rows of a ledger go by the ID. The name of a
collection, a command or an effect in the API and in the code of a fill stays
the ID too, so no client and no fill changes.

- **Write the name** in each reference of the declaration: `to`, `writes`,
  `patchable`, `scope`, `emitted_by`, an invariant and the other keys.
- **Write the ID** in `schema_changes`, in `schema_history` and in the settings
  of a component.
- **Never change or remove an `id`.** STEGO never writes one.

Each run of `stego compat`, `stego plan` and `stego apply` names what the new
name shows, such as `renamed: Client.surname has the id last_name, and shows
the values stored for it`. Read these lines: when two things get a new name in
one release, only you can see that two IDs are crossed.

When you forget the `id`, STEGO sees a thing that is gone, and refuses the
change. The fault gives the line to write. Do not declare a `drop` for the old
name: the contract step of a drop deletes the stored values for good. For a
command, a query, a controller, a worker on a schedule, a collection, an effect
and an invariant, `stego compat` cannot tell a new name from a removal and an
addition in one release. So take the old one out in a release of its own when
it must go. A destination, and a worker that consumes one, go in two releases:
see [Remove a worker](workers.md#remove-a-worker). An account and a transfer
code of a ledger never go, because no row of a ledger is ever deleted: keep the
line, and use it no more.

| What you want | What to do |
|---|---|
| Another new name later | Change the `name` again. The `id` stays. |
| The first name back | Write it as the `name`, remove the `id`, and put the other name in `old_names`. |
| A new field with the name of a dropped field | Give it an `id` that is not used, such as `email_2`. The fault gives a free one. |
| Two things that change names with each other | This is not possible while both exist, because a schema change could then mean either one. Use another name. |

#### Both names of a field in the API

A client that knows only the old name must not break, so the API serves a
renamed field under both names until its next major version (ST-SUP-RC20-OC73).
`old_names` holds each old name, and `last_version` the last major version of
the API that serves it: the number at the end of `base_path`. When you forget
the line, `stego compat` refuses the change and gives the line to write.

- **Answers** give the same value under both names.
- **Requests** take either name, also in `fields`, `orderBy` and `search`. Two
  names with one value are one value.
- **Two different values** happen when a client reads a row, changes the name
  that it knows and sends the whole row back. The name whose value is not the
  stored one is the change. When both differ from the stored value, and on each
  create, the answer is 400 with an entry for each name. A `secret` field is
  never compared, so two different values for it are always 400.
- **The OpenAPI document** marks the old name `deprecated` and names the new one.
- **The CLI** takes the old flag and the old member of a file, sends the new
  name, and says so on standard error.

To take the old name away, raise the major version, such as `/api/shop/v2`, and
leave `old_names` as it is or remove it: a version after `last_version` neither
takes the old name nor gives it.

#### Both addresses of an entity

The address of a collection and the `kind` of its rows come from the name of the
entity, so an entity takes `old_names` too. The API then serves the collection
at both addresses, such as `/clients` and `/customers`. Both give the same rows,
with the same permissions and limits.

- **The old address** answers as before: with the old `kind`, the old links in
  `href`, and a `Link` header that names the present address. A request takes
  either name as its `kind`, at both addresses.
- **An address that you wrote yourself** with `path_prefix` does not hold the
  name of the entity. It stays one address, and keeps the old `kind` until the
  next major version.
- **The routes of commands and queries** are yours: a new name of an entity
  changes none of them.
- **The clients that STEGO makes** use the present address. An apply document
  with the old `kind` goes on working.

Fills, events and the audit name an entity and a field by the ID. The names of the Kubernetes objects, the image, the database
roles, the Kafka groups and the telemetry keep the ID of the service.

### The checks of a schema change

`stego validate` and `stego plan` also warn when the sign-off of a fill counts only
because of a key that the change adds to `SIGNERS`; with `--strict` this is a fault.
`stego plan --strict` also refuses a plan that would change a generated file; see
[the checks of a pull request](../README.md#the-checks-of-a-pull-request).

Checking holds each schema change against its field as its own step leaves
it: the declared field with each later step undone, the last first
(ST-DECL-Q17). So one field can change more than once. A retype from `int32`
to `string` and then a retype from `string` to `int64` are each checked from
their own `from` to the type that their own step gives, and a relax before a
retype names the field as it is at the relax. A change that does
not suit the shape at its step is refused, and the fault names the step, such
as `schema_history[2]`, and the shape of the field after it. Only one change
that moves the rows of a field can be at expand at one time, so put the
contract step of the first change before the expand step of the next. An add
finishes at its expand step, so a later change of the field that it adds is
not refused for that reason.

## Add steps

`stego apply` writes the add steps for you. Before it plans, it puts one
schema change of kind `add`, with its expand step, at the end of the schema
history for each new entity, and for each new field that is optional or has a
default on an entity of the base. Their IDs are `add-<entity>-<field>` and
`add-<entity>` in lower kebab case. Apply names each step that it writes;
commit them with the record. `stego plan` lists the steps that apply writes
and saves no plan until they are in the declaration. Apply writes no other
kind of step: declare a retype, a require, a drop or a unique yourself.
A generated file that is missing is written again by `stego apply` with no
flag; only a generated file that was edited by hand stops the apply.

The other flags of plan and apply, such as `--strict`, do not change this
check: `--strict` holds the secret sources of the environment variables, as
[delivery](delivery.md) tells.

Plan and apply check the declaration against the base before they plan: the
ref that `--base` names, or the default branch of the repository. The default
branch is the branch of `origin` that `refs/remotes/origin/HEAD` names, else a
local `main`, else `master`. When the check refuses the declaration, plan and
apply write nothing. When the service folder is in no Git repository, there is
no check, and plan and apply say so. A new repository with no commit holds no
base: when the service has no record either, plan and apply take it as the
first release, with no check, and say so. When the service has a record, a
release may have run, so plan and apply stop: commit the service folder with
its record. `stego init` tells you to commit before the first release, also
the example content it writes (and `stego init --empty`, which writes none),
and the `go.mod` that it writes with the module path of `--module`. A
repository is new only when HEAD names no commit, it has no ref, it is not
shallow, it has no `FETCH_HEAD`, and its object store holds no commit. A
checkout by commit, such as `git fetch <url> <ref>` and
`git checkout FETCH_HEAD`, has commits but no branch. Such a repository, any
other repository with commits but no such branch, or one that git cannot read,
stops plan and apply: name the base with `--base`.

One repository can hold more than one service, each in a folder of its own.
Add a service in a branch: run `stego init` and `stego apply` in its folder,
and commit the folder with its record. When the base holds no `service.yaml`
at the path of the service folder, plan, apply and `stego compat` take the
service as new, with no released version to check against, when all of these
hold:

- No release in the base, in the commit where the branch began, or in the
  default branch has the name of this service.
- Each folder with a release that the branch held when it began, or that the
  branch held later and the base holds, still holds the same service, with its
  `service.yaml` and its record. A service that `main` gained later, and that
  the branch never held, does not count.
- The history of the base and of the default branch removed no release that had
  the name or the folder of this service.
- The record of the service folder, if there is one, names this service.

Else the service can be a released one whose folder moved, or the base is from
before its first release. Then the command refuses, and names the folder, the
service and the correction. The check finds the released version by its path
and cannot follow a folder that moves. Thus move the folder of a released
service in a change of its own, with no change of its declaration. The
commands refuse that change, and work again when the base holds the new path.
When you remove or rename one service and add another, merge the first change
before the second one. When you copy a folder to start a new service, give the
copy a name of its own and remove its `.stego/state.yaml`.

The same rules hold for a service whose `service.yaml` is in the base with no
record: for example, when `main` got the declaration before the first
`stego apply`. While no release is in the base, the command refuses only what
it finds, such as a release of this service in the default branch. Then the
base is from before that release: name a base that holds it.

A release can run on after its folder is gone from `main`. Thus, when a service
that `main` removed comes back, name the last commit that held it with
`--base`, and put the service back at the path that it had there.

This check reads the commit where the branch began, the default branch and
their history. It takes the default branch from `origin`, else the local `main`
or `master`. If the default branch of `origin` has another name, run
`git remote set-head origin --auto` one time in the clone. The check of a new
service refuses a clone whose history is cut: run `git fetch --unshallow`, or
set `fetch-depth: 0` for `actions/checkout`. A service with a release in the
base needs only the commit of the base, and so does the first service of a
repository when the base holds its `service.yaml`. Keep `.stego` a folder: the
check cannot read a record behind a symbolic link, and refuses it.

Do not move and rename a released service in one change. In two cases it still
passes as a new service, with a warning: a copy of the old folder stays, or you
name a base from after the old folder was removed. Git shows the same when a
new service begins as a copy of another one, so a refusal would stop that
service with no way out. The warning names each service whose entities the new
one declares:

- **It is that service with a new name.** Its database holds rows, and nothing
  was checked against them. Write `id: <old name>` in the `service.yaml`, and
  run the check again. It then refuses, and tells you what to do.
- **It is another service.** Give it a database of its own. The migration Job
  refuses a database whose first tables are not those of the service.

A new service that has a record gets a warning, because STEGO cannot see a
release that was made from another branch than the default one. If a release of
the service runs already, name its commit with `--base`.

## Relax steps

A relax changes one field in place, in one release, with no new column and no
copy of the rows (decision on finding F12 of the schema-change research,
owner, 2026-11-13). It has an expand step only, and that step finishes it.
Declare it with the field and a `definition` that says what the field was
before the change, one item for each attribute that the change relaxes:

| Change | Item | Example |
| --- | --- | --- |
| A longer `max_length` | `max_length N`, the old length | `max_length 40` |
| More enum values | `values V1 V2 ...`, the old values | `values calm busy` |
| A default where there was none | `no default` | `no default` |
| A required field made optional | `required` | `required` |
| An enum made a string with no `max_length` | `type enum, values V1 V2 ...` | `type enum, values a b` |
| A field taken out of the search | `searchable` | `searchable` |

```yaml
schema_changes:
  - {id: note-title-relax, kind: relax, entity: Note, field: title, definition: max_length 40}
  - {id: note-size-relax, kind: relax, entity: Note, field: size, definition: "required, no default"}
schema_history:
  - {change: note-title-relax, phase: expand}
  - {change: note-size-relax, phase: expand}
```

Every value that the release before writes stays valid, and it can read every
value that the new release writes, so both releases run on the same schema.
The check against the base refuses a narrowing: a shorter `max_length`, an
enum value taken away, a field made required, and a type change that
PostgreSQL cannot make without a rewrite, such as an enum made a string with a
`max_length`. Those still need a new field, a copy and a drop, in that order:
the contract step of the drop deletes the old values for good. `stego compat`
names the relax to declare when you relax a field with no schema change.

`stego compat` exits 2 with a cause class, and never says `No fault`, when it cannot run the checks of `stego validate` for a cause other than the registry (see [stego compat](compat.md)).

The step's own migration runs one `ALTER TABLE` that reads no row under its
`ACCESS EXCLUSIVE` lock: the new `CHECK` of the field `NOT VALID` as
`<table>_<column>_relax`, a longer `character varying`, `DROP NOT NULL` and
`SET DEFAULT`. `ALTER COLUMN TYPE` scans the table again for each validated
`CHECK` on the column, so when the type changes, the old `CHECK` goes in the
same statement; the new `CHECK` holds each new write. In the same transaction,
after the `ALTER TABLE`, the migration gives the column a comment, the relax
marker, that states the exact form after the step of each attribute that it
relaxes: the type, nullable, the default and the `CHECK`. A second migration
validates the new `CHECK`, which blocks no read and no write, and a third drops
the old `CHECK`, when it is still there, and gives the new one the name
`<table>_<column>_check`.

The schema check of each release accepts on a marked column, for each
attribute, only the form of its own manifest or the exact form that the marker
states. Any other form stays a fault: a longer type, a dropped `NOT NULL`, a
default or a `CHECK` that the relax did not declare is refused on a marked
column as on any other. A release whose manifest states the relaxed form
accepts only that form, so for it the marker no longer counts. A role that owns
the table can write such a marker by hand, as it can change the table itself.
A relax needs the runtime library v0.108.0 or later in the release before:
`stego compat` refuses a relax on a base that pins an older one, and names the
version to deploy first.

### Drop the search index of a field

The item `searchable` says that the field had its search index before the
step, and is out of the search after it: it sets `searchable: false`, or its
`max_length` is over 500 characters (see
[searchable](fills.md#searchable)). Such a relax has two steps:

- Its expand step runs the `ALTER TABLE` of the other items and keeps the
  search index, so the pods of the release before can restart, and a
  rollback to it is possible. A relax with only the item `searchable`
  changes no column at expand.
- Its contract step, in a later release, drops the search index
  `<table>_<column>_search` with `DROP INDEX IF EXISTS`, under the lock
  timeout of a step. As the contract of a drop, it refuses while a pod of a
  release before the expand step reports itself, as the schema check of a
  release before postgres-adapter 6.34.0 refuses the table with no such
  index. It reads no row and keeps each row.

Until the contract step, the index stays, and a value of more than about
2,700 bytes still fails its write.

```yaml
schema_changes:
  - {id: note-body-relax, kind: relax, entity: Note, field: body, definition: searchable}
  - {id: note-summary-relax, kind: relax, entity: Note, field: summary, definition: "max_length 400, searchable"}
schema_history:
  - {change: note-body-relax, phase: expand}
  - {change: note-summary-relax, phase: expand}
  # in a later release, when no pod of a release before the expand steps runs:
  - {change: note-body-relax, phase: contract}
  - {change: note-summary-relax, phase: contract}
```

`stego compat` names the relax to declare:

- On a base whose release ran a postgres-adapter before 6.34.0, each public
  string field of a listed entity with a `max_length` over 500 has its search
  index, and the head needs a relax with the item `searchable` for it.
- A new `searchable: false` on a searched field needs the relax too.
- A relax that makes a `max_length` longer than 500 must also name the item
  `searchable`. Without it, no step drops the index, and a long value fails
  its write.
- On such a base, a drop or a retype that gives back a public long text field
  of a listed entity, with no relax with the item `searchable` of it, needs
  the item `searchable` at the end of its `definition` (before a `pattern`),
  such as `definition: "string, optional, max_length 1000, after name,
  searchable"`. A dropped entity of a listed dropped collection needs
  `searchable: true` on each such field. The fault gives the definition to
  write. The item keeps the search index of the base in the stored shape;
  it is taken only on a public string field with a `max_length` over 500.

No schema change builds a search index. Thus `stego compat` refuses a head
that puts a field of the base back into the search, such as a field whose
`searchable: false` the head takes away.

The schema check of a release before postgres-adapter 6.34.0 refuses the
table with no search index of the field. Its pods that run go on, but a pod
of the release before that starts after the step fails its schema check.
During that rolling deploy, do not restart the pods of the release before,
and do not roll back to it after the step. A rollback needs the index again,
which fails when a value of the field is longer than about 2,700 bytes.

## Within steps

A reference can be held within a field: `within: project_id` on the reference
`sprint_id` of a ticket means that the ticket and its sprint must have the
same project (ST-DECL-INV93, ST-DECL-Q42). The tables hold this rule with a
composite key: a unique key of the tenant column, `project_id` and `id` on the
sprints, and the foreign key of the tenant column, `project_id` and
`sprint_id` of the tickets onto it (ST-SUP-RC01-OC46). A first release has the
key in `001_initial`. When the tables of the release before have rows, add
`within` with a within step, which has an expand step only:

```yaml
schema_changes:
  - {id: ticket-sprint-within, kind: within, entity: Ticket, field: sprint_id}
schema_history:
  - {change: ticket-sprint-within, phase: expand}
```

The step builds the unique key `CONCURRENTLY` in its index migration, adds the
foreign key `NOT VALID` in its keys migration, `<step>_keys`, after the index,
and validates the key in its validate migration, which blocks no read and no
write. A row that breaks the rule, such as a ticket of one project in a sprint
of another, stops the migration job at the validate migration. Its refusal
names the step, the table and the key, and no value of the row. Correct or
remove the rows that break the key, then run the migration job again: it
continues at the validate migration. `stego compat` names the within step to
declare when you add `within` to a reference of a table with rows. A change or
a removal of `within` has no step yet, so the check against the base refuses
it.

## Tree steps

The table of an entity with a `tree` has two things more than another table
(ST-SUP-RC01-OC59): the nullable column `tree_removed_at`, which marks a deleted
row whose rows below it are not deleted yet, and the index
`<table>_<parent>_tree` on the tenant column, the parent and `id`. A first
release has both in `001_initial`. When the tables of the release before have
rows, make the entity a tree with a tree step. Its `field` names the parent of
the tree, and it has an expand step only:

```yaml
entities:
  - name: Node
    tree: {parent: parent_id, max_depth: 20}
schema_changes:
  - {id: node-tree, kind: tree, entity: Node, field: parent_id}
schema_history:
  - {change: node-tree, phase: expand}
```

The parent must be a field of the base already, or have an add step before the
tree step. The step adds the column, which writes no row again, and builds the
index `CONCURRENTLY`. For a parent with `within`, it also builds the unique key
and adds the foreign key, as a within step does, so declare no within change for
the parent. Its validate migration then reads the rows of each tenant and stops
the migration job when they are no tree. The refusal names the step, the table,
the number of rows in a circle of parents or below one, and the number of rows
deeper than `max_depth`, and no value of a row. Give these rows another parent
or none, or declare a larger `max_depth`, then run the migration job again: it
continues at the validate migration.

The schema check of the release before accepts the column and the indexes, but
not the foreign key of a parent with `within`. During that rolling deploy, do not
restart the pods of the release before, as with a within step.
The release before does not hold the rules of a tree either. Until its last pod
stops, it can still write a parent that closes a circle, or a row that is too
deep. The reads and the delete of the new release end on such rows, but a row in
a circle is below no top row, so no caller finds it from the top. When callers can
move rows, stop the moves during the deploy, or look for such rows after it.

`stego compat` names the tree step to declare when you make an entity of the base
a tree. No step removes a tree or moves it to another parent yet, so the check
against the base refuses both. To stop its use, keep `tree` and take `children`,
`path`, `size` and `shared` from the collections.

## Trash and archive steps

An entity whose table has rows gets or loses `trash` and `archive` by a schema
change of its own (ST-SUP-RC01-OC60). The change has an `id`, a `kind` and an
`entity`, and no other value:

```yaml
entities:
  - name: Node
    trash: {keep_for: 30d}
schema_changes:
  - {id: node-trash, kind: trash, entity: Node}
schema_history:
  - {change: node-trash, phase: expand}
  - {change: node-trash, phase: contract}   # in a later release
```

| Kind | The expand step | The contract step |
|---|---|---|
| `trash` | Adds the columns `trashed_at` and `trashed_by`, and for a tree with a rule that is wider than one parent also `trashed_under`. Builds the index of the marked rows, and for each unique rule an index of the live rows beside the index of today | Drops the old unique indexes. It is always necessary |
| `archive` | Adds the columns `archived_at` and `archived_by` and the index of the marked rows. This finishes the change | None |
| `untrash` | Stops while a row is in the trash. Then it refuses a new mark and builds the unique indexes of all rows again | Stops again while a row has the mark, then drops the columns. It is always necessary |
| `unarchive` | Stops while a row is in the archive. Then it refuses a new mark | Stops again while a row has the mark, then drops the index and the columns. It is always necessary |

Put the setting in the entity in the release with the expand step of `trash` or
`archive`, and take it out in the release with the expand step of `untrash` or
`unarchive`. `keep_for` is no part of the table: change it in any release, with no
schema change.

**Between the two steps of `trash`** the old unique indexes still count a row in the
trash. A value of such a row is then still taken. Nothing is ever there twice. Make
the contract step when no pod of the release before runs.

**Before `untrash` or `unarchive`**, empty the trash or the archive: first release a
version with no operation and no command that sets the mark, then restore,
unarchive or delete the rows. A step that finds a marked row stops the migration job,
and its message tells how many rows have the mark. So no row comes back to
life because a line went out of `service.yaml`. `stego compat` refuses the change while
the release that runs has an operation that sets the mark, and warns when a command or
a worker of it can do so.

An entity of a first release, and one that an `add` step adds with the setting, has
the columns in its first table and needs no change. Finish one change of a mark
before the next one of the same mark. The two marks do not wait for each other.
A change that gives a table with a trash its first rule that is wider than one parent,
or that takes the last one away, is refused: take the trash off first.

See [Trash and archive](trash-and-archive.md) for what the settings do.
## Follows steps

A reference with `follows: true` lets a row go with the row that it names (see
[Rows that go with another row](follows.md)). The table of the named entity then
has the nullable column `removed_at` and an index of its marked rows,
`<table>_removed_at_marked`. A tree uses its column `tree_removed_at`. The table of
the reference has the index `<table>_<reference>_follows`, in which a removal finds
its rows. When the tables of the release before have rows, add `follows` with a
follows step, which has an expand step only:

```yaml
entities:
  - name: Task
    references:
      project_id: {relation: project, permission: add, follows: true}
schema_changes:
  - {id: task-follows, kind: follows, entity: Task, field: project_id}
schema_history:
  - {change: task-follows, phase: expand}
```

The step adds the column, which writes no row again, and builds each index
`CONCURRENTLY`. When other rows follow the same entity already, it builds only the
index of the reference. An add step that brings the entity or the reference does
the same work, so declare no follows change beside it.

The release before does not know the mark. Until its last pod stops, such a pod
still shows a deleted project and its tasks, and it can still add a task to it. The
worker deletes such a task too. A row that refers to the project and does not
follow it stops the removal: its message waits, and it ends when you delete that
row. So do the first delete of a large row after the deploy.

`stego compat` names the follows step to declare. An unfollows step takes `follows`
away again.

## Unfollows steps

An unfollows step takes `follows: true` off a reference, in two releases
(ST-SUP-RC01-OC61). You need both, because rows that a caller deleted can still be
in their tables. The worker deletes them, and until then only `follows` hides them.

The first release keeps `follows: true` and has the expand step:

```yaml
entities:
  - name: Task
    references:
      project_id: {relation: project, permission: add, follows: true}
schema_changes:
  - {id: task-ends, kind: unfollows, entity: Task, field: project_id}
schema_history:
  - {change: task-ends, phase: expand}
```

From this release, the delete of a project with a task is refused with 409
`reference.in_use`. A delete that the release before began goes on: its rows stay
hidden, and the worker deletes them.

The second release takes `follows: true` out and has the contract step:

```yaml
entities:
  - name: Task
    references:
      project_id: {relation: project, permission: add}
schema_history:
  - {change: task-ends, phase: expand}
  - {change: task-ends, phase: contract}
```

The migration job refuses the contract step, and changes nothing, in two cases:

- A pod of a release before the expand step still runs.
- A deleted row is left that the new release would show again. The line
  `migrate: the step is refused` names the change and the number of rows. Let the
  first release run until its worker deleted them, and run the job again. If the
  number does not go down, do what [Run a service with a
  tree](trees.md#run-a-service-with-a-tree) tells.

Rows of a retired tenant do not count: no release shows them.

**References on one way.** When a comment follows a task, and the task follows a
project, end the upper reference first, or both in one release. `stego validate`
refuses to end the lower one alone: a comment would keep a task that must go with
its project.

The column `removed_at` and the indexes stay in the tables. The pods of the first
release read them while the second release starts. The column is empty and takes no
space in a row. When you add `follows` again later, its step finds them.

## Unique steps

A field of a table with rows can become unique: `unique: true`, or a place
in a `unique_composite`, on a field of an entity of the base. The rows of the
table can already hold one value two times, so declare a unique step of the
field. Its `field` names the field, and it has an expand step only:

```yaml
entities:
  - name: Site
    fields:
      - { name: name, type: string, max_length: 64, unique: true }
schema_changes:
  - {id: site-name-unique, kind: unique, entity: Site, field: name}
schema_history:
  - {change: site-name-unique, phase: expand}
```

The step builds the unique index of the tenant column and the key, such as
`sites_name_key`, `CONCURRENTLY` in its index migration, which blocks no read
and no write. For a field in a `unique_composite`, the key is the group, and
the step makes the whole group unique. A field of a new entity, or a new field
of an add step, needs no unique step: its add makes it unique.

When two rows of one tenant hold one value of the key, the build of the index
fails, the job drops the invalid index, and the migration job stops. Its
refusal names the index migration, the index and the table, and no value of a
row. Find the rows with a query such as
`SELECT tenant_id, name, count(*) FROM sites GROUP BY 1, 2 HAVING count(*) > 1`,
correct or remove them, then run the migration job again: it builds the index
again. Rows of two tenants that hold one value are no duplicate, because the
key starts with the tenant column. From the end of the build, a write of the
release before that gives a second row one value of the key fails with 409
`conflict`. From runtime v0.189.0, the release before names the field of the
key too, from the name of the index, as the new release does; before runtime
v0.189.0, it names no field.

A unique key also tells a writer that a row holds a value. A create or an
update that gives a row the value of another row of the same tenant gets 409,
also when the writer cannot read that row. On a `pii` field, such as an email
address, a user of one tenant can so learn that the email address is already
in the tenant. Before you make a `pii` field unique, weigh that against the
need for the key: who can write rows of the entity, and whether a 409 tells
them more than the list that they can read. A field of sensitivity `secret`
can never be unique.

The schema check of the release before accepts the new unique index from
runtime library v0.183.0, when the index is valid and ready and its columns
hold no secret, so its pods can restart after the index migration. While
the index builds, it is not valid yet: a pod of the release before that
restarts then fails its schema check until the build ends, so do not restart
those pods during the index migration.
`stego compat` refuses a new unique step on a base that runs an earlier runtime
library, and names the version to deploy first. When you make a field of the
base unique with no step, `stego compat` names the unique step to declare.

A field and an invariant of the entity cannot have the same name.

### The unique change of a declared invariant

A `unique` change whose `field` names a declared invariant of kind `unique`
makes the invariant hold on a table with rows, from postgres-adapter 6.42.0
(ST-SUP-RC01-OC35). It takes two releases:

```yaml
invariants:
  - {name: site_name_eu, kind: unique, on: Site, by: [name], where: "region = 'eu'"}
schema_changes:
  - {id: site-name-eu-unique, kind: unique, entity: Site, field: site_name_eu}
schema_history:
  - {change: site-name-eu-unique, phase: expand}
  # the next release adds:
  - {change: site-name-eu-unique, phase: contract}
```

The expand step changes no table and refuses no write. Its index migration
builds a plain lookup index of the tenant column and the `by` columns,
`<invariant>_dups`, `CONCURRENTLY`: it has no `where` and is not unique, so the
schema check of the release before, which still runs, accepts it. Its
migration job then runs a backfill that counts the duplicate groups of the key
of the invariant (rows of one tenant that the `where` selects and that hold one
value of `by`), writes the count into the checkpoint row of the change in
`stego_schema.backfills` and reports it as `schema.backfill.duplicate_groups`:
counts only, never a value. Each batch finds the rows of a key through the
lookup index, so a batch costs about the same on a large tenant as on a small
one (about 40 ms for 1000 rows of a tenant of 500 000 rows, against about
0.8 s with no index), and a batch slower than 1 s halves the next one.

The name `<invariant>_dups` is reserved for the lookup index. Generation
refuses the unique change when that name is the name of a declared invariant,
or of a table, an index or a constraint of the generated schema. Do not give
a hand-made index or a table that the declaration does not hold this name: the
expand step fails on each run when the index of that name has another
definition, and takes it when the definition is the same, and the contract
step then drops it.

The contract step checks, before it changes anything, that the backfill is
complete and that no duplicate group is left in the tenants of the tenant
list. While one is left it refuses with the fault class
`schema_change.unique_duplicates`, the change and the count, and writes no
ledger row: find the rows with a `GROUP BY` of the `by` columns `HAVING
count(*) > 1`, correct or remove them, and run the migration job again. The
count reads the rows of each listed tenant under the long statement timeout of
1 h. Then its index migration builds the unique index of the invariant, named
by the invariant, `CONCURRENTLY`, and drops the lookup index `CONCURRENTLY`
before it writes its ledger row, so the table keeps the unique index alone.
This drop runs as the build does: with no lock timeout (`lock_timeout` 0) and
under the statement timeout of the index migration, not under the lock timeout
of a step. It blocks no read and no write, but it waits for each transaction
that uses the table; when it stops, the job writes no ledger row and the next
run drops the index again. A
duplicate written in between stops that migration as for a unique step: the
invalid index is dropped at once, no index and no ledger row of the index
migration stay, and the job builds it once the duplicate is gone. When the
rows of the listed tenants hold no duplicate group and the build still meets
one, the rows are of a tenant that the tenant list `stego_tenants` does not
hold, which the count under row-level security does not read: the refusal
says so; provision that tenant and correct its rows, or remove them.

Limits: no other schema change of the entity may have a step at or after the
first step of the unique change (declare it after the contract step), and the
schema check of the release of the expand step does not know the new index, so
its pods that restart after the contract step log a schema manifest fault
(an alert, not a refusal) until the release of the contract step replaces them.

Only the contract step drops the lookup index. When the change is never
contracted (the release of the contract step is never declared, or the
service goes back to the release before the expand step, and the ledger keeps
the rows of the expand step), the lookup index stays. It refuses no write and
the schema check accepts it, but each write of the table also writes it. To
remove it, drop it by hand, outside a transaction:
`DROP INDEX CONCURRENTLY IF EXISTS public."<invariant>_dups";`

### An invariant that an earlier release left out

The archetypes rest-crud 3.306.0 to 3.362.0 (rpc-service and browser-service
1.306.0 to 1.362.0) left each declared invariant out of the generated service
and gave no message. The database of such a release has no index and no trigger
for the invariant, no write was checked against it, and the table can hold rows
that break it. `stego plan --base` reads the schema manifest of the base to
find this, and names the invariant and the change to make.

For an invariant of kind `unique`:

1. Find the rows that break it. Use the `by` columns and the `where` of the
   invariant, and the tenant column of a pooled service. Run the query as a
   role that row-level security does not hide rows from:

   ```sql
   SELECT tenant_id, name, count(*) FROM public.sites
   WHERE region = 'eu' GROUP BY tenant_id, name HAVING count(*) > 1;
   ```

2. Correct or remove those rows. Only you know which row of a group is the
   right one.
3. Keep the invariant in the declaration, and add its unique change at expand.
   Release it. The backfill of that release counts the groups that are left.
4. Add the contract step in the next release. It builds the unique index, and
   from then on the service refuses a second row.

For an invariant of kind `sum_limit`, no schema change builds the trigger on a
table with rows. Remove the invariant, and state the rule as a slot binding at
`before_create` and `before_update`. To find the rows that break it now,
compare the sum of the children of each parent with its limit:

```sql
SELECT p.id, p."limit", sum(c.amount) FROM public.budgets p
JOIN public.allocations c ON c.budget_id = p.id
GROUP BY p.id, p."limit" HAVING sum(c.amount) > p."limit";
```

A service with no released database needs only `stego apply`.

## Index steps

A list searches a public string field in its search by a case-insensitive
prefix, `search=name ^= 'acme'`, only when the field has a prefix index: a
lower-case copy of the column, `name_lower`, and the index of the tenant
column and the copy, such as `vendors_name_prefix` (ST-SUP-RC01-OC55,
decision ST-SUP-Q244). Without it, a prefix search would read every row of
the tenant, so the list answers 400 for `^=` on that field and takes only `=`
(security review sec-73, M1). An index step adds the copy and builds the
prefix index of one field. It has an expand step only:

```yaml
schema_changes:
  - {id: vendor-name-index, kind: index, entity: Vendor, field: name}
schema_history:
  - {change: vendor-name-index, phase: expand}
```

The field is a public string field in the search of an entity that a
collection lists: not `pii` or `secret`, and not out of the search
(`searchable: false`, or a `max_length` over 500 with no `searchable`). One
index step names a field. Its step comes after the step that adds the field
or its entity, if any.

The copy is a stored generated column, `text` with the C collation,
generated always as `lower(name)`; for a field with `max_length`, a
`character varying` column, PostgreSQL casts the column to `text` for
`lower`, as in `lower((name)::text)`. A list reads the copy with a range in
the C collation, from the lower case of the text up to the next text that
does not start with it. Under row-level security PostgreSQL uses an index
only for a condition whose operators are leakproof: the `>=` and `<` of text
are, while `lower(name)` and `LIKE` are not, so an index of `lower(name)`
would never serve the list of the runtime role (security review sec-73, M2).

The step adds the copy in its own migration. On a table with rows,
PostgreSQL writes each row again for a stored generated column, under a lock
that blocks reads and writes, and the step has the statement timeout of a
step that takes a strong lock, 15 seconds: a table too large for that fails
the step, and the migration job stops with its error and changes nothing.
Then the step builds the index `CONCURRENTLY` in its index migration, which
blocks no read and no write, and checks its definition before its ledger
row. The schema manifest names the copy with its expression and the index
with its columns, so the schema check of each start checks them too. The
schema check of the release before takes the copy in its exact form and the
index, so its pods can restart after the index step.

PostgreSQL does not change the type of a column that a generated column
reads, so a `relax` that changes the type of a field with a prefix index,
such as a longer `max_length`, is refused at generation. The contract of a
`drop` of such a field, and of a `seal` or a `retype` of it, drops the copy with the column.

Every prefix index comes from an index step: of an entity of `001_initial`, of
an entity or a field that an earlier add step added, and of one that an add
step of the same release adds, with its index step after the add. So no
migration that a release applied changes its body. A new entity of an add step
gets no prefix index from its add step: declare its index step in the same
release when its list needs the prefix search.

## Drop steps

A drop removes a field or an entity in two releases (ST-GEN-Q47). The release
with the expand step stops reading and writing the old column or table, and
the release before it keeps running on the same database. A later release,
with the contract step, drops the old column or table.

A drop is only for values that can go: the contract step deletes them for good.
If the field or the entity only has a new name, do not declare a drop. See
[Give a field or an entity a new name](#give-a-field-or-an-entity-a-new-name).

A drop of a file field, or of an entity with one, waits until no file of it is
left (see [Change a file field](files.md#change-a-file-field)).

### Drop a field

Remove the field from the entity, and declare a drop with the field and its
Definition. The Definition gives the field as the entity declared it, so that
the first migration `001_initial` stays the same:

```yaml
entities:
  - name: Product
    fields:
      - { name: name, type: string, max_length: 100 }
      - { name: status, type: enum, values: [draft, active] }
schema_changes:
  - {id: product-legacy-note-drop, kind: drop, entity: Product, field: legacy_note, definition: "string, optional, max_length 200, after name"}
schema_history:
  - {change: product-legacy-note-drop, phase: expand}
```

The Definition starts with the type. Then it gives one item for each
attribute that the field had, separated by commas:

| Item | Means |
|---|---|
| `min_length N`, `max_length N` | the length limits of a string |
| `min N`, `max N` | the limits of a number |
| `values V1 V2 ...` | the values of an enum; an enum must have them |
| `default D` | the default of the field |
| `optional` | the field was optional |
| `unique` | the field was unique |
| `pii` or `secret` | the sensitivity of the field |
| `after F` or `first` | the place of the field: after the field `F`, or the first field |
| `pattern P` | the pattern; it comes last, because a pattern can hold a comma |

The place is required. Give the field before it in the entity, as the entity
is at the step of the drop: a field that an earlier step dropped is not
there. An item that the Definition does not name, the field did not have.
`stego compat` names the Definition to declare when a field of the base is
gone: for example, `the Definition string, max_length 200, optional, after
name`. When you drop more than one field of an entity, declare the drops in
the order that `stego compat` names them: then each place is right. When the Definition does not give the field back exactly, the first
migration of the head is not the one of the base, and `stego compat` refuses
it.

The expand migration keeps the old column, its CHECK and its indexes:

- For a required field, it drops the NOT NULL of the column. When the field
  had no default, it gives the column the `fill_value` of the drop as its
  DEFAULT, or else the zero value of the type (the empty string, 0 or
  false). So each row that the new release writes has a value that the
  release before can read. When the zero value does not suit the field, as for
  an enum, a `min_length` or a `min` above 0, checking refuses the drop until
  you give a `fill_value` that suits. A timestamp, a jsonb or a bytes field
  has no zero value, so it needs a `fill_value`.
- For an optional field, it sets a DEFAULT only from a `fill_value`, because
  NULL is a value of the old field.
- It marks the column with the relaxed form of the change (as a relax step
  does), so that the schema check of the release before accepts the column.
  This needs the runtime library v0.108.0 or later in the release before.
- It makes the table of the release reports, `stego_schema.releases`.

Each statement takes a short lock and reads no row.

#### A client that still sends the dropped field

The API of the expand release does not know the field. From rest-crud
3.227.0, a create, an update and an upsert whose body holds the field refuse
it with 400 and the problem type `validation-error`, which names the member,
and the write changes nothing. A patch refuses it in the same way from
3.215.0. Before 3.227.0, a create and an update ignored the member, and a
create gave 201 with no value of the field.

In the time between the two releases, the release before and the new release
serve the same routes. A client that the release before knows, and that still
sends the field, thus fails at each request that the new release gets, and
passes at each request that the release before gets. The release before keeps
the field: it writes the value, and the old column keeps it until the
contract step.

Thus, before you deploy the release with the expand step, change each client
to stop sending the field, and build the CLI and the SDKs again. If a client
must keep sending the field for a time, keep the field in the API until each
client stops sending it, and only then declare the drop.

### Remove an entity

Keep the entity and the collections over it as they are, and add
`dropped_by` with the ID of a drop that names the entity and no field:

```yaml
entities:
  - name: Promotion
    dropped_by: promotion-drop
    resource_type: promotion
    fields:
      - { name: product_id, type: ref, to: Product }
      - { name: percent_off, type: int32, min: 1, max: 90 }
schema_changes:
  - {id: promotion-drop, kind: drop, entity: Promotion}
schema_history:
  - {change: promotion-drop, phase: expand}
```

A drop of an entity takes no Definition and no `fill_value`. From the expand
step, STEGO generates no API, no client, no repository, no handler and no
schema manifest entry for the entity and its collections. Nothing else of the
declaration may name it: no reference, command, query, worker, subscription
or invariant. The declaration keeps it, so that the first migration, the add
step that made its table and the contract step come from the declaration
alone. The expand migration changes no table and makes only the table of the
release reports.

Keep the definition of the resource type in your `schema.zed`, with the
relations of its references. The release before still writes its
relationships, and SpiceDB refuses a schema that removes a definition with
relationships. Checking refuses a schema that does not hold it. The
relationships stay in SpiceDB while the entity stays declared (ST-SUP-RC29-OC25).

### The contract step of a drop

Put the contract step of the drop in a later release, after the release of
its expand step:

```yaml
schema_history:
  - {change: product-legacy-note-drop, phase: expand}
  - {change: product-legacy-note-drop, phase: contract}
```

The migration first checks, in its own transaction, that no process of a
release that does not know the expand migration of the drop runs, as the
contract step of a retype does (see "Contract steps"). Such a release still
reads the old column or table. When a process of it reports itself, the job
exits non-zero, writes no ledger row, changes no schema and names the change,
the expand migration and the version label of that release. Stop the release
before, and run the job again.

Then the step runs each statement in its own short transaction, under a lock
timeout of 1 s, and again after a pause when a lock wait ends at that
timeout, at most 10 times:

- for a field, `ALTER TABLE ... DROP COLUMN IF EXISTS`, which also drops the
  CHECK and the indexes of the column;
- for an entity, first each foreign key of the table, the tenant key too,
  each in its own transaction, and then `DROP TABLE IF EXISTS`. So no
  statement holds the lock of a busy table that the dropped table refers to
  and the lock of the dropped table at one time.

Each statement first takes the lock of the table and then checks the running
releases again in its transaction. So when a process of the release before
reports itself during the step, the step stops and leaves the table with all
its keys.

A drop cannot be undone: the contract step deletes the values of the column or
the rows of the table, and no step gives them back. Take a backup before you
release it. The step counts a process of the release before as stopped when
its last report is older than three of its report intervals: 30 s with the
default interval of 10 s, and at most 180 s. A process that is still alive but
cannot write its report for that time, for example during a database failover
or on a paused node, does not stop the step. So stop and remove every pod of the
release before (its Deployment or ReplicaSet) before you run the migration job
of the contract step. A run that stops part way recovers on the next run,
and the ledger row comes last. The release of the expand step keeps running
before, during and after the contract step.

Limits: a drop of a reference, and a drop of a unique field that is required
or gets a default, are not built yet; generation refuses them and names the
reason. A table that another live table refers to cannot be dropped: remove
the reference first.

## Seal steps

A seal moves a field that the base stores in clear to its sealed column, when
the head declares it `sensitivity: secret` (decision ST-DECL-Q44). A field
that is secret from its first release is sealed from the start and needs no
seal. A seal runs in two releases, as Rails `support_unencrypted_data` with a
backfill and the encrypted attributes of GitLab do: the release with the
expand step writes the value in clear and sealed, the controller seals each
row, and a later release with the contract step drops the clear column.

```yaml
entities:
  - name: Member
    fields:
      - { name: email, type: string, max_length: 255, sensitivity: secret }
schema_changes:
  - {id: member-email-seal, kind: seal, entity: Member, field: email, from: pii}
schema_history:
  - {change: member-email-seal, phase: expand}
```

`from` is the sensitivity of the field in the base: `public`, `pii`, or no
`from` when the field had none. `from: public` and no `from` are the same: a
field with no sensitivity is public, and a list searches it, so its search
index stays on the clear column until the contract step drops the column.

The seal changes the Go type of the field in the generated code at once, in
the release with the expand step: a fill of a command or a worker that reads or
sets the field gets `sealed.Secret` in place of `string`, and reads its text
with `Reveal()` and sets it with `sealed.SecretOf(text)` (see
[sealed.Secret](fills.md#sealedsecret)). Change each such fill in the same
release, or `stego test` and the build fail. A query fill does not read a
secret field. Give `from: secret` for a field that the base
already declared `sensitivity: secret` and that a release before runtime
v0.135.0 (postgres-adapter 6.13.0) stored in clear; see [Seal the secret
fields of a release before runtime v0.135.0](upgrade.md#seal-the-secret-fields-of-a-release-before-runtime-v01350). A seal is only of a
readable secret: a `compare_only` field needs a hash, and a seal does not make
one. A field has one seal only, and no other schema change may name a sealed
field, but an add or a relax before the seal, which finish at their expand
steps. Keep the other attributes of the field as the base has them: the
baseline with the seal undone is the field in clear, so `001_initial` stays
the same.

The seal changes the answers of the API at once too, in the release with the
expand step. From that release on, the answers of the collection, the lists,
the queries, the events and the audit do not hold the field, and the OpenAPI
document marks it `writeOnly` (see [Who reads a
secret](fills.md#who-reads-a-secret)). A create, an update, an upsert or a
patch still takes it in the body. The release before still returns the field
in its answers, also while both releases run side by side, so the same row
can come back with the field from the release before and without it from the
new release. A client that reads the field must stop reading it before the
expand step: tell the clients before you deploy the release.

### The expand step

The expand migration adds the column `<column>_sealed`, nullable `bytea` with
no default, and changes nothing else. The schema check of the release before
accepts the new column. The migration also makes the table of the release
reports, `stego_schema.releases`, and the seal checkpoint of the change in
`stego_schema.seals`.

The functions of the seal checkpoints, which the seal job calls, are not in
the body of the migration, and not in its digest. Each migration Job runs
them again with `CREATE OR REPLACE` after each migration that it applies and
once at its end (postgres-adapter 6.21.0 or later). So a new release can
change these functions on a database where an earlier release applied the
expand step, and the ledger check still passes. The ledger accepts the
digests that postgres-adapter 6.19.0 and 6.20.0 wrote for the steps of a
seal.

While the step is open:

- The release of the step writes each value twice: in clear in the old column,
  which the release before reads, and sealed in `<column>_sealed`. So you can
  roll back to the release before, and it reads each value that the new
  release wrote. **The value stays in clear in the old column until the
  contract step.**
- A read takes the clear value when the two columns differ, because only a
  release before writes the clear column alone.
- The release before still reads the clear column and writes the value in
  clear: in its audit, its audit sink and its outbox, of each row that it
  writes; and in its audit and its audit sink only, of each row that it reads
  when the entity has a `pii` field, also of a row that the release of the
  expand step made. A read writes no outbox event. The contract step does not
  remove these copies (see [Where the values
  of the field stay after the contract](#where-the-values-of-the-field-stay-after-the-contract)).
  So stop the release before as soon as the release of the expand step
  serves. The seal job waits for that anyway.
- `stego plan` lists the step with the backfill `the seal job of the
  controller under the lease stego.backfill.<change ID>`.
- The controller runs the seal job each 10 minutes, under the lease
  `stego.backfill.<change ID>`. It reads 100 rows at a time in ID order, in
  the transaction of each tenant, seals each row whose sealed value is not
  set, seals again each row whose sealed value is not the clear value, and
  moves its checkpoint in the same transaction. A stop loses no work, and the
  next run goes on from the checkpoint. The job changes no version and writes
  no audit row and no event. It logs the rows that it sealed and checked, and
  no value.
- The job starts a pass only while no process of a release before the step
  reports itself. A database cannot seal a value, because it has no key, so a
  write of a release before after a pass can leave a sealed value older than
  its clear value. When a release before reports itself after the start of a
  pass, the pass starts again. Its report stays in `stego_schema.releases`
  while the seal is open, also after a clean stop.

The release before must report itself: its processes write
`stego_schema.releases` from runtime v0.120.0 (postgres-adapter 6.4.0). Over an
older release, or a base record with no pin, `stego compat` and `stego plan`
refuse a new seal: first deploy a release with runtime v0.120.0 or later and no
new schema step, then declare the seal. While a seal is open, do not roll back past a
release that reports itself (runtime v0.120.0 or later). Plan and apply with
no check against the base, such as in a folder with no Git repository, refuse
an open seal: give `--base` with the release that runs now. The first pass also waits 3 minutes
after the expand step, so that each running process of the release before
reports itself first.

The controller runs the seal job when it gets the controller lease, at its
start, and then each 10 minutes. A run waits, and seals nothing, while the
checkpoint row of the seal is younger than 3 minutes or a process of a
release before reported itself in its last three report intervals, such as in
the last 30 seconds. The migration Job that first applies the expand step on
the database makes the row, and a restore keeps the row of the dump with its
time. The first run of the seal job on a database and a start of its server
where no run saw the row before, as after a restore or a restart of the
server, also waits, and the 3 minutes then count from that run (runtime
v0.168.0 or later). Thus the first run after a rollout usually waits, and the first pass
runs 10 minutes later: a seal then takes 10 to 13 minutes before you can
deploy its contract step. When the row is 3 minutes old and no process of
the release before reported itself in its last three report intervals, a
controller that starts runs the pass at once. A pass reads
100 rows at a time, with a pause of 50 ms after each batch, so its time grows
with the number of rows. Look for the log line `seal of a secret column` with
`completed=true` before you declare the contract step.

The migration Job of the release with the expand step makes the row of the
lease `stego.backfill.<change ID>` in the lease table. A later migration Job
that applies the expand step, such as the Job of a later release on a restored
database, makes it too, when the lease table is there. When the row is not
there, the seal job cannot run: from runtime v0.150.0 each run logs `the lease
of the seal job is not in the lease table` at the level error, with the lease,
and the controller reports the job as failed. Run the migration Job of the
release of the expand step, and the job runs at its next tick. In the same
way, from runtime v0.157.0, a run that finds no seal checkpoint while the
clear column is still in the table logs `the seal of a secret column has no
checkpoint while its clear column is there` at the level error and completes
no pass; run the migration Job of the release of the expand step, which makes
the checkpoint.

The service needs its key ring: the api, worker and controller modes read
`STEGO_SECRET_KEY_RING_FILE` (see [Rotate and back up the key ring of the
secret fields](operations.md#rotate-and-back-up-the-key-ring-of-the-secret-fields)).
The service must run the controller mode, or checking refuses the seal.

### The contract step of a seal

Declare the contract step in the next release, after the seal job completed a
pass and no release before runs. Until then the clear column holds the secret
in the table, in the WAL and in each backup that you take, so keep the open
window short: `stego plan` warns of a seal that is open since a release
before.

```yaml
schema_history:
  - {change: member-email-seal, phase: expand}
  - {change: member-email-seal, phase: contract}
```

The contract migration refuses, changes no schema and writes no ledger row:

- while a process of a release before the expand step reports itself;
- while the seal job has not completed a pass, or a release before reported
  itself after the start of the last pass;
- while the last pass did not run in this database instance: the database,
  the start of its server and the table of the seal checkpoints. A restore
  and a restart of the database server make a new instance, so the seal job
  must complete a new pass after each (postgres-adapter 6.21.0 or later);
- while a row of a tenant of the tenant list, active or retired, has a clear
  value and no sealed value.

Each refusal names the change and the remedy: run the migration Job of the
release of the expand step and then that release, with its controller, until
the seal job completes a pass. A row of a
tenant that the tenant list does not hold is never sealed: the refusal names
it, and you provision the tenant or remove its rows. Then the
migration adds the CHECK `<table>_<column>_sealed_complete` NOT VALID and
validates it, which reads every row, also a row of a tenant that the list
does not hold. For a required field it makes the sealed column NOT NULL. Then,
in one transaction that checks the step again, it drops the CHECK and the
clear column, which drops its CHECK and its indexes, and deletes the seal
checkpoint. Each statement takes a short lock, with the lock timeout and the
retries of the other contract steps, and a run again after a failure part
way goes on. After the contract the field is in `<column>_sealed` alone.

A retired tenant stays in the tenant list, and a retire deletes no row, so
its rows keep their clear values. From runtime v0.207.0 the seal job seals
the rows of each tenant of the tenant list, also of a tenant that you retire
before the expand step or while the seal is open, and the re-seal job moves
their values to the first key of the ring (decision ST-SUP-Q219 (a)). A
retire does not stop the contract, and no clear value of a retired tenant
stays in the table after it. With a runtime before v0.207.0 the seal job
passed over the active tenants only, so after a retire each pass completed
and the contract refused for ever with `rows of the listed tenants with a
clear value and no sealed value` (walkthrough 29, SEAL-RETIRE). To end that
wait, deploy the release of the expand step again with runtime v0.207.0 or
later. Its seal job does not trust a pass of the earlier runtime: before it
takes a completed pass as done, or goes on with a pass after its last
tenant, it reads each tenant of the tenant list that the pass went over for a
row with a clear value and no sealed value, one query for each tenant and
sealed column. When it finds one, it logs `command.seal.clear_left` and
starts a new pass, which seals the rows of the retired tenants. When that
pass completes, run the migration Job of the contract step again. The read
runs at each run of the seal job while the pass is completed and the
contract has not run, so keep the seal open no longer than you need. Each
read has the lock timeout (2 s) and the statement timeout (10 s) of a batch
of the seal job; a read that does not end in them fails the run, which then
trusts no pass, and the next run tries again.

The seal job of postgres-adapter 6.33.0 and later reads each row, also a row
whose ID is the zero UUID (`00000000-0000-0000-0000-000000000000`), such as a
row of an import or of direct SQL. The code that an earlier adapter generated
does not read such a row. When you move a service whose code an earlier
adapter generated to runtime v0.207.0 or later without building it again, for
example with `go get` or a dependency bot, a zero-UUID row in clear stays in
clear: at each run the read finds it, logs `command.seal.clear_left` with
`first_null` `false` and starts a new pass, which reads every row of every
tenant, and the contract refuses. This goes on until you build the release
with postgres-adapter 6.33.0 or later (rest-crud 3.276.0 or rpc-service and
browser-service 1.276.0) and deploy it. The line then names that adapter.

The contract does not wait for the release of the expand step to stop, as the
contract of a drop or a retype does not wait for the release of its expand
step: deploy the release of the contract step in the usual order, its
migration Job first and then its Deployments, while the release of the expand
step serves. A process of the release of the expand step with runtime v0.150.0
or later goes on after the contract: the first statement of the entity that
fails because the clear column is gone makes the process read and write the
sealed column alone from then on, and the call runs again once, so the client
gets its answer. The process logs `the contract step of a seal dropped the
clear columns` once for each entity, and its seal job logs that the seal has no
checkpoint and does no more work. Each process of that release that starts
after the contract logs the fault of the schema manifest for the clear column,
which is an alert, and goes on in the same way. Thus you can also go back to
the release of the expand step after the contract, but not past it.

When an entity has two or more open seals, declare the contract step of each
of them in the same release. A process of the release of the expand step reads
and writes the sealed columns alone only when the clear column of each open
seal of the entity is gone, so with one clear column dropped and another there
it would answer 500 to each create, read and update of the entity. So `stego
compat` and `stego plan` refuse the contract step of one seal of an entity
while the base holds another seal of the same entity open.

A process of a release of the expand step with a runtime before v0.150.0 needs
the clear column: after the contract it answers 500 to each create, read and
update of the entity until the release of the contract step replaces it
(walkthrough 14). So `stego compat` and `stego plan` refuse the contract step
over a base whose record names a runtime before v0.150.0, or no runtime: first
deploy a release with runtime v0.150.0 or later and the seal still at expand,
and then declare the contract step.

### Where the values of the field stay after the contract

The contract removes the value in clear from the table only. Each copy that a
release wrote while the field was not secret stays where it is:

- The audit rows in `public.audit_event`: the state before and after of each
  create and update, and the state of each pii read, that a release before
  the expand step wrote, also while it ran beside the release of the expand
  step. Such a row can hold the value of a row that the release of the expand
  step made after the expand, because the release before reads it in clear
  (walkthrough 17). The audit rows are chained by hashes, so STEGO does not
  change them. No audit row of the release of the expand step, or of a later
  release, holds the value.
- The entries of the audit sink in `stego_audit_sink.entries` and the
  messages of the outbox in `stego_outbox.messages` that a release before the
  expand step wrote, also while the seal was open, until their own retention
  removes them, and each copy in the systems that read them, such as the
  topics of a consumer and the store of the audit sink.
- The stored answers of the idempotency keys in `public.idempotency_keys`
  that a release before the expand step wrote, such as the answer of each
  create, until the retention of the keys removes them (`idempotency.retention`,
  24 hours by default). A release of a service with no secret and no pii field
  has no key ring, so it stores each answer in clear. The release of the expand
  step, and each later release, has the key ring of the `secret` field, and
  stores each answer sealed with it (ST-SUP-RP07-LC13): no answer that it
  stores holds the clear value. The contract step does not remove the clear
  answers. They are gone one retention after the last process of the release
  before stopped.
- The rows of the clear column in the WAL and in each backup taken before the
  contract, until the retention of the WAL and of the backups ends. A restore
  of such a backup brings the clear column back (see [Restore a database with
  an open or finished seal](#restore-a-database-with-an-open-or-finished-seal)).

Treat these copies as data of the class that the field had before the seal,
such as `public` or `pii`, until their retention ends. To limit them, declare a
field `sensitivity: secret` in its first release. The entries of the default
audit sink go when the retention of the audit rows ends, and the outbox keeps no
copy of an audit message that the sink took. A redaction of the audit rows
that keeps the chain valid is decided, and not built yet (ST-SUP-Q188, option
(c)).

### Make a public field personal

You can change `sensitivity: public` to `pii` with no schema step when no list
searches the field. The new release then protects each value that it writes.
Each old value stays in the copies that a release before wrote. `stego compat`
and `stego plan` warn of this, and name the field and each store with its
retention:

- the audit rows and the audit sink,
- the outbox, also a parked message, which stays until a person resolves it,
- the stored answers of the idempotency keys,
- the change events, when they carry the field,
- the WAL and the backups.

The warning does not refuse the change, because the change makes the field
safer. Tell the people who asked for a deletion the longest of these times.

### Restore a database with an open or finished seal

A backup holds the schema of the release that ran when you took it. When you
restore a backup from before the contract step of a seal, or from before its
expand step, the database goes back to that schema, and a later release must
take it through the steps again:

1. Stop every process of every release of the service first, also of the
   release of the expand step, and start only the new processes that the
   next steps name. A process of the release of the expand step that ran
   after the contract reads and writes the sealed column alone until it
   stops, so on the restored database it would leave the clear value of a
   row older than its sealed value. From runtime v0.157.0 such a process
   checks the table again, at most once each second, and writes the clear
   column again once the restore brings it back with the seal checkpoint of
   its change, but a call that runs while the restore runs can still write the
   sealed column alone. A clear column with no checkpoint, such as one added by
   hand, gets no value: the process logs it at the level error and writes the
   sealed column alone. Then restore the
   backup, as [Restore from a backup](operations.md#restore-from-a-backup)
   tells.
2. Run the migration Job of the release that runs now. When the backup is from
   before the contract step of a seal, the Job applies the steps up to that
   contract step, makes the seal checkpoint and the lease of the seal job, and
   then refuses: `the contract step of the schema change <change> waits for its
   seal`. This is the expected result.
3. Run the release of the expand step of the seal, with its controller, until
   the seal job logs `seal of a secret column` with `completed=true`. The first
   pass waits until the checkpoint row of the seal is 3 minutes old, so that
   each process of a release before reports itself. A backup from after the
   expand step holds an older row, but the first run on the restored database
   waits too, so the pass runs at the next run, 10 minutes later (see [Restore from a backup](operations.md#restore-from-a-backup)).
   A pass that completed before the backup does not count: the first run ends
   it, and the contract step refuses until the new pass completes. A restore
   in place with no `--create` and a restart of the database server have the
   same effect, so expect one more pass after each. When the release of the expand step logs
   that the lease of the seal job is not in the lease table, run its migration
   Job first.
4. Run the migration Job of the release that runs now again. It applies the
   contract step and each later step. Then start its Deployments, and stop the
   release of the expand step.

A backup from after the contract step holds no clear column, and the
migration Job of the release that runs now applies the later steps with no
wait.

## Relate steps

A release can give the rows of an entity a new relation that the runtime
writes for each row. Examples are `relation tenant: tenant` on the resource
type of the entity in `authz/schema.zed`, a new relationship whose subject is
a field, and a new reference with a relation. The pods of the new release
write the tuple of the relation for each row that they make. The rows that
are there before the release, and the rows that the pods of the release
before make during the rollout, do not get it. Thus a permission through the
new relation, such as `permission edit = owner + tenant->approver`, is not
true on those rows, and a check gives 404 (walkthrough 24, P2-R2).

Declare a relate step in the same release as the new relation (runtime
v0.192.0, postgres-adapter 6.31.0, rest-crud 3.258.0). Name the entity and the
relation:

```yaml
schema_changes:
  - {id: payout-tenant-relate, kind: relate, entity: Payout, relation: tenant}
schema_history:
  - {change: payout-tenant-relate, phase: expand}
```

A relate has an expand step only, and no field. `stego validate` refuses a
relate when:

- the entity has no resource type, or a tenant does not own its rows;
- the relation is not `tenant`, the relation of a relationship whose subject
  is a field, or the relation of a reference. A relationship whose subject is
  the caller of the create cannot be given to the rows that are there, because
  no row holds the caller. Declare such a relationship in the first release of
  the entity (see [Who writes the relations of a new
  row](fills.md#who-writes-the-relations-of-a-new-row));
- the declaration does not run the controller mode.

Generation refuses the relation `tenant` when `authz/schema.zed` does not give
the resource type the relation `tenant` of the subject type `tenant`.

### The check against the base

`stego compat --base` and `stego plan --base` read the declaration and the
schema of the base. They give a fault of ST-GEN-INV33 for each relation that
the head writes for each row of an entity of the base and that the base does
not write (runtime v0.196.0, rest-crud 3.262.0):

- For an entity that a tenant owns, the fault suggests the relate step at
  expand. Declare it, and the check accepts the head.
- For a relation whose subject is the caller of the create
  (`subject_source: caller`), no row holds the subject, so no relate step can
  give the rows the tuple. The fault suggests no schema change. Give the
  permission another path: a relation that the rows get, such as the relation
  of a reference, of a field that the rows hold, or `tenant`, with its relate
  step.
- For an entity that is `shared` or `system`, the relate job does not read
  its rows, so no relate step can give them the tuple of a relationship or a
  reference. The fault suggests no schema change. Give the permission another
  path, through a relation that the base writes already.

A base that binds no `authorization` schema writes no relation. Thus a head
that adds the schema gets a fault for each relation that it writes for the
rows of the base, such as the relation `organization` of each reference to
`Organization`. Declare a relate step for each of them.

### Relate a field

A relationship whose subject is a field needs a create that decides a
permission. Generation refuses a field relationship on an entity whose
create is `public` (ST-SUP-Q118). The reason: a public create decides no
permission, so the client of the create could select the subject and give
access to a user of its choice. A collection under a parent always has a
public create, so the limit applies to it too. Thus, before you relate a
field, do one of these:

- For an entity with no parent, give the create a permission on the
  service-level resource, such as `create: create_organization`, and give
  the `service` definition that permission. The caller of a create must then
  hold it.
- Make the rows in a declared command that has a permission. The runtime
  writes the field relationship at the create of the command.
- When the subject is a row of the service, use a reference with a relation
  in place of the field. The create decides the permission of the reference
  on the referenced row, and the relate gives the rows that are there the
  relation of the reference.
- When the subject is the caller of the create, take it from the caller
  (`subject_source: caller`). A relate cannot give such a relation to the
  rows that are there, because no row holds the caller.

An example of the first form. The release before has the optional field
`approver` and a public create; the release adds the relationship, the
permission of the create and the relate step:

```yaml
entities:
  - name: Organization
    resource_type: organization
    permissions: {create: create_organization, read: view, list: view, update: edit, delete: edit}
    relationships:
      - {relation: approver, subject_source: field, subject_field: approver, subject_type: user}
    fields:
      - { name: name, type: string, unique: true, min_length: 1, max_length: 255 }
      - { name: approver, type: string, optional: true, max_length: 255 }

schema_changes:
  - {id: organization-approver-relate, kind: relate, entity: Organization, relation: approver}
schema_history:
  - {change: organization-approver-relate, phase: expand}
```

```text
definition service {
	relation operator: user
	relation organization_creator: user
	permission create_organization = organization_creator
	...
}

definition organization {
	relation owner: user
	relation approver: user
	permission view = owner + approver
	permission edit = owner
}
```

The field holds the subject ID of the user, as the authorization provider
holds it for the caller: the account of the person, a UUID (see
[Accounts](tenant-members.md#accounts)). The create permission is decided on the tenant-qualified ID of the
service-level resource: the base64url of the tenant ID, a `/`, and the
base64url of the service name. A grant on `service:<service name>` gives
nothing, and each create of the user gets 404. For the service
`organizations`, the tenant `acme`, the user `dora`
as the creator, and the user `erin` as the
approver:

```bash
b64() { printf %s "$1" | base64 | tr '+/' '-_' | tr -d '=\n'; }
dora=<account of dora>
zed relationship create "service:$(b64 acme)/$(b64 organizations)" organization_creator "user:$dora"
# The value of the field approver in the body of the create or in a stored row:
printf '%s\n' "<account of erin>"
```

The value of the field `approver`, in the body of the create or in a stored row,
is the account ID of the approver.

The runtime sets the subject of a field at the
create only: an update or a patch that changes the field gets 400 with the
name of the field. A pod of the release before can still change the field
during the rollout, and it changes no tuple. The relate job removes the
tuple of the former subject and writes the tuple of the subject that the row
holds now (see below). ST-GEN-TD04 runs this example in a rolling deploy
(ST-SUP-RP10-LC58-T04).

A relate of a field or a reference grants access from the values that the
rows hold now. The release before wrote those values under its own rules: it
decided no permission of the new reference, and the head may let fewer
callers write the field. `stego validate` warns of each such relate
(`relate-stored-values`). Before the release, check the stored values, such
as with a query of the rows whose field names a subject that must not get the
relation, and correct them. A relate of `tenant` gets no warning: the tenant
of a row is the tenant that wrote it.

The expand migration of the relate changes no table. It makes the table of
the release reports, the checkpoint row of the change in
`stego_schema.seals` and the lease `stego.backfill.<change ID>`, as the expand
of a seal does. The relate job of the controller then gives each row the
tuple, as SpiceDB bulk imports and the backfill jobs of Zanzibar-style
systems do for a new relation:

- It runs at start and each 10 minutes, under the lease of the change, in
  passes over the tenants in ID order and the rows of each tenant in ID
  order, 100 rows at a time.
- A pass starts only while no process of a release before the step reports
  itself, and completes only when none reported itself after its start. Thus
  the pass comes after the last pod of the release before stops, and each
  row that such a pod made is in it. While the release before runs, the job
  logs that it waits.
- For each row it stages the tuple through the authz outbox in a transaction
  of the tenant, which locks the rows `FOR SHARE` and moves the checkpoint.
  For a field or a reference, it first stages the delete of each tuple of
  the relation on the row, and then the touch of the subject that the row
  holds now, or no touch when the row holds none. A pod of the release
  before can change the field, such as during the rollout or after a roll
  back, and it changes no tuple of the relation. Thus a former subject loses
  its access after the pass.
  A delete or an update of a row waits for the batch, so its own tuple change
  comes after the tuple of the job. The relay writes each tuple with a touch,
  so a tuple that is there does not change, and a pass again is safe.
- Each batch that stages tuples writes one audit row with the action
  `backfill-relation` and the tenant as the resource. Its after state names
  the change, the resource type, the relation and the count of the tuples
  that the batch touched (`tuples`).
- Each run writes the info line `command.relate.pass` with the change, the
  entity, the relation, the rows read (`checked`), the tuples staged
  (`related`), and `completed` and `waits`.
- After a restore, or a restart of the database server, the next pass runs
  again, as for a seal.

A completed relate has no more work. Keep the relate step in the
declaration: the schema history keeps each step.

## The migrations of the steps

`001_initial` holds the tables of the first release: the declaration with
every schema step undone. Each step is one more migration, after the
migrations of the components, in the order of the schema history. Its name
is `step_<position>_<change>_<phase>`, such as
`step_0001_add-note-body_expand`. The migration of an add creates the table
of the new entity, with the row-level security of an owned table in a pooled
service, or adds the column of the new field with its checks, its foreign
key and its indexes. It changes nothing that is there. `stego plan` lists
each new step with its change, kind, phase, migration, trigger and backfill.
A new database and a database that each release migrated in turn get the
same schema.

A step on a table with rows takes only short locks. Its own migration adds
each CHECK and foreign key `NOT VALID`, so it reads no row while it holds
its lock. Each index of the step is a migration of its own after it,
`step_<position>_<change>_<phase>_index_<nn>`, which builds the index with
`CREATE INDEX CONCURRENTLY` outside a transaction. A build that fails drops
its invalid index at once, and the next job builds it again. When that drop
fails, the job tries it again, at most 5 times; when it still fails, the job
fails and names the invalid index, which you must drop by hand. Before the
job records an index build, it checks that the index is valid and has the
definition of the step: a table or an index of another definition that has
the name of the index fails the job. A retype then has the migration
`..._sync`, which adds the sync trigger after the indexes, so each index of
the new column is valid before the trigger converts a value into it. The last migration of the step, `..._validate`, validates the constraints in its own
transaction, which blocks no read and no write. Each migration of a step
waits at most 1 s for a lock, and runs for at most 15 s, or 1 h for an index
build or a validation. When the lock wait ends, the job tries again after a
short random pause, at most 10 times, so a request that queues behind the
step waits at most 1 s. An index build has no lock timeout, because
`CREATE INDEX CONCURRENTLY` waits for each older transaction and blocks no
read and no write while it waits; its statement timeout of 1 h holds.

An add of a field that is required and has no default is refused, because
the rows that the table holds cannot take it. Make the field optional or
give it a default. An entity that refers to an entity that a later step adds
is refused too: put the step that adds the other entity first.

The marker of the database holds the digest of the stored shape of the
first release, from postgres-adapter 6.2.0. A change of a collection or a
permission does not change it. The first migration job of postgres-adapter
6.2.0 or later on a database that an earlier release made writes the new
digest into the marker, once. A pod of the earlier release that restarts
after that job fails its marker check: during that rolling deploy, do not
restart the pods of the earlier release. A change of the indexes of a collection over
an entity of the base is refused, because no schema step builds such an
index yet. See [stego compat](compat.md).

The release before a step must run postgres-adapter 6.1.0 or later, because
an earlier ledger refuses the row of a step that it does not know. The check
against the base refuses a new step on such a base and names the version to
deploy first.

## The collation of the search indexes

The search index of each searched field and the tenant column of a table is
in the C collation, on each key of the type `text` or `character varying`,
such as `CREATE INDEX "boards_title_search" ON public."boards" ("tenant_id"
COLLATE pg_catalog."C", "title" COLLATE pg_catalog."C")`. A key of another
type, such as a `uuid` reference or a number, has no collation. A list
compares text in the code-point order, so its search, its order and its
cursor use the index, and a compare does not depend on the locale of the
database (ST-SUP-RC01-OC56, decision ST-SUP-Q305).

A release before this order built the search indexes in the default
collation of the database, in `001_initial` and in the index migrations of
its steps. Those bodies stay as they ran: the ledger accepts the digest of
each such body as an earlier digest. After the ledger, the migration job
builds each search index that the database holds in another form again:

1. It builds the index of the C collation under a temporary name,
   `stego_cp_<16 hexadecimal digits>`, with `CREATE INDEX CONCURRENTLY`,
   which blocks no read and no write. A temporary index that is not valid,
   such as from a job that stopped during its build, is dropped first.
2. It checks that the new index is valid, ready and of its definition.
3. In one short transaction it drops the old index and gives the new index
   the name of the old one. This transaction waits at most 1 s for its lock,
   and tries again after a pause, so a write waits at most about 1 s behind
   it.

The old index serves the running release until the swap. A job that stops
at any point comes to the same indexes on its next run. On a table with
many rows the build takes time, within the statement timeout of an index
build, 1 h. No declaration and no schema step is needed.

### The collation of the unique indexes

Each unique index of a table is in the C collation too, on each key of the
type `text` or `character varying`: the index of a `unique` field, of a
`unique_composite` group, of the `upsert_key` of a collection with its scope
and implicit fields, of the key `(tenant_id, <within field>, id)` that a
`within` reference refers to, and of a declared invariant of kind `unique`,
such as `CREATE UNIQUE INDEX "folders_code_key" ON public."folders"
("tenant_id" COLLATE "C", "code" COLLATE "C")`. A write compares its key
with a key on each level of the index, so in the collation of a glibc locale
a long value made each write of the table take seconds. The C collation is
deterministic, as the default collation is, so the index refuses the same
duplicates with the same constraint (ST-SUP-RC01-OC57, decision
ST-SUP-Q305). The upsert lookup and each declared list of a command or a
worker compare the tenant and each text term in the C collation, so the
index serves them.

The ledger accepts the digests of `001_initial` and of each step body in two
earlier forms: as a release before the code-point order wrote them, with no
collation in an index, and as release 3.353.0 wrote them, with the search
indexes in the C collation and the unique indexes in the default collation.
So a database of either takes the release. The migration job rebuilds a
unique index of another form as it rebuilds a search index. A `within` foreign key is bound to the unique index that it
refers to, and PostgreSQL drops no such index, so the short transaction of
the swap drops the key, drops the old index, renames the new one and adds
the key again `NOT VALID`, which checks each new write at once and reads no
row. Then the job validates the key in its own transaction, which blocks no
write. A job that stops before the validation leaves the key `NOT VALID`,
and its next run validates it; a row that breaks the key stops the job with
the refusal that names the key, as the validation of a within step does.
The build of the new index can take long, so the swap locks the table of
the index and of each bound key first and then checks again, under the
locks, what the job checked before the build: the old index in its earlier
form, the new index valid, and each key as the release made it. A key or an
index that was changed by hand during the build makes the swap roll back
and change nothing, and the check of the schema manifest refuses the
database (ST-SUP-RC01-OC57-T08).

## Retype and require

A retype gives a field a new type. Declare the conversion to the new type
and the inverse conversion back, by the names that the database component
declares, and the type before the change in `from`:

```yaml
schema_changes:
  - {id: orgsetting-rank-retype, kind: retype, entity: OrgSetting, field: rank,
     from: int64, conversion: int64_to_text, inverse_conversion: text_to_int64}
```

The postgres-adapter declares these conversions: `integer_to_int64`,
`int64_to_integer`, `integer_to_text`, `int64_to_text`, `bool_to_text`,
`text_to_integer`, `text_to_int64` and `text_to_bool` (`integer` is
`int32`). A conversion is total, or total only under a constraint of the
field: a text converts to an int64 only under one of the patterns
`^[0-9]{1,9}$`, `^-?[0-9]{1,9}$`, `^[0-9]{1,18}$` and `^-?[0-9]{1,18}$`.
Checking refuses a conversion that the component does not declare for the
two types, a conversion that is not total over the field before the change
and has no `fill_value`, and an inverse conversion that is not total over
the field after the change (ST-DECL-INV62, ST-DECL-INV63). Checking also
refuses a retype where the CHECK of one column could refuse a converted
value of the other: between two integer types the fields before and after
the change have the same `min` and `max`, and between a number or a boolean
and a text neither field has a `min`, a `max`, a `min_length`, a
`max_length` or `values`. Give the field
before the change, with its constraints, in `definition`, such as
`string, pattern ^[0-9]{1,9}$`; a pattern is the last item, as it can hold
a comma.

### Widen an int32 to an int64

A widening from `int32` to `int64` loses no value. From rest-crud 3.264.0
you can declare it with the same bounds on the two sides, also with no
`max`, and also for a field that `patchable` names (ST-DECL-Q48):

```yaml
entities:
  - name: Item
    fields:
      - { name: lead_days, type: int64, min: 0, default: 0 }

schema_changes:
  - {id: item-lead-days-retype, kind: retype, entity: Item, field: lead_days,
     from: int32, definition: "int32, min 0, default 0",
     conversion: integer_to_int64, inverse_conversion: int64_to_integer}
schema_history:
  - {change: item-lead-days-retype, phase: expand}
```

Checking compares the bounds within the range of `int32`, because each side
holds only such values while the change is open. A missing `min` or `max`
is the bound of its type. Thus `min 0` and no `max` on the two sides are
the same bounds, and the inverse conversion `int64_to_integer` is total.

The steps are the steps of each other retype:

1. The release of the expand step adds the column `lead_days_int64` and
   the sync trigger. Each write of the release before goes to the two
   columns, and each write of the new release goes back to the old column.
   The migration job of the new release copies the rows there before the
   rollout.
2. While the expand step is open, the new release takes at most
   2147483647 for the field, in its API and in each command. A larger value
   gets 400, because the column of the release before cannot hold it. Its
   OpenAPI document gives `maximum: 2147483647`.
3. A later release with the contract step drops the old column. That
   release takes the whole `int64` range, with the bounds that the
   declaration gives.

The JSON type of the field stays a number. Thus a client of the release
before keeps working, but only until a value above the `int32` range
(2147483647) is written. After the contract step, a client that holds the
field as an `int32`, such as the Go SDK of the release before, cannot read
a row with such a value: a read of the row fails, and so does each list
that holds it (walkthrough 27, W-OLD). Thus move each typed client, such
as a Go SDK and a TypeScript client, to the release of the expand step
before you release the contract step.

A field that `events.fields` of its entity names is also a field of the
change events, and their consumers read its type as a contract. Thus
`stego compat`, and step 3 of the upgrade, refuse this retype at the same
`events.version` (ST-GEN-INV39). The rule does not accept the widening as
a change with no break: after the contract step the field takes values
above the range of `int32`, and a consumer that holds the field as an
`int32` cannot read them. Raise `events.version` by one in the release of
the expand step, such as from 1 to 2. Each event of that release gives the
new version as `data_version`. A consumer of the version before keeps
reading the field, because its JSON type stays a number, until a value
above 2147483647 is written (walkthrough 29, W-EVT). Move each consumer to
the new version, and make it hold the field as an `int64`, before you
release the contract step.

Do not add `max: 2147483647` to the field at the contract step to keep
the old clients working. The checks refuse it (ST-GEN-INV33): the max
changes the stored shape of the field, and no schema step declares that
change. Also, do not change the definition of the retype in a later
release: a schema change that a release declared stays as it is. A max
that the release of the expand step declares is accepted, but it stays:
no schema step takes a `min` or a `max` off a field, so the field never
gets the whole `int64` range (walkthrough 28, W-OLD2).

The field keeps its name in the API, but its JSON type in the API changes with
its type: a retype from `int64` to `string` changes the value `14` to `"14"`,
and a retype from `string` to `int64` changes `"14"` to `14`. The OpenAPI
contract of the release after the change gives the new type. Thus a client
that reads the field must accept both types while the two releases run.

A retype also breaks the writes of an old client. Each release checks the
JSON type of the field in a request body by its own OpenAPI contract. Thus
the new release refuses a write of the old type with 400, such as
`value must be a string` for `14`, and the old release refuses a write of the
new type, such as `value must be an integer` for `"14"`. A client that writes
the field must send the type of the release that gets its request. Before
the rollout, change each client so that it reads both types, and so that it
writes the new type only to the new release. Or move the clients only after
the old release stops.

Give the field before the change in `definition` with each of its
settings, such as `int64, default 0`, also when the conversion does not need
a constraint. With no definition, the field before the change has its type
alone, so `stego compat` finds a table that differs from the base. The fault
names each column and constraint that differs, with its form in the base and
in the head, and names the retype that gives no definition.
Its values go to a new column,
`<field>_<type>`, such as `rank_string`, which stays its column after the
contract step. The expand step adds the column, nullable, its CHECK
`NOT VALID` and its indexes, and then the sync trigger, which converts each
write of the release before into the new column and each write of the new
release back into the old one. A value that does not convert gets the fill
value. The migration job of the
new release converts the rows there before the rollout, under the lease of
the change, and the contract step waits for a backfill with no failed row.
Only one retype can be at expand on a table at one time. A retype
of a field in a unique key or that is unique after it, of a reference, of a
string with a `max_length`, and of the counter `generation` is not built,
and neither is a require of a unique field, whose rows would all get the
fill value. The contract step counts the rows with the old column set and
the new one empty last, and waits while one is left.

A retype changes the Go type of the field in each slot contract that holds the
entity: the commands, the queries and the workers that read or write it. Thus
the evidence of each such fill is stale after the retype, also when its code
does not use the field. `stego validate` names each one, such as `fill
"share-member" is stale ... the contract command.command changed after its
evidence`. For each fill that it names, change the code when it reads or
writes the field, run `stego test` (it exits non-zero when a fill records no
evidence), and sign the evidence again with `stego fill sign <fill>` and a key that `SIGNERS` lists (with another key, fill sign warns, and the fill stays not qualified). Do this in the same change as the retype.

A require adds a required field with no default. Declare the value that
each row there gets in `fill_value`:

```yaml
  - {id: user-locale-require, kind: require, entity: User, field: locale, fill_value: en}
```

Its expand step adds the column with the fill value as its default, and
nullable. PostgreSQL keeps the default in the catalog and rewrites no row,
so each row there and each insert of the release before read the fill
value at once. A require has no sync trigger and no backfill. Its contract
step makes the column NOT NULL in short steps (a CHECK `NOT VALID`, its
validation, `SET NOT NULL`, the drop of the CHECK) and keeps the default.

A require also breaks the writes of an old client, as a retype does, while
the two releases run:

- The new release requires the field in its OpenAPI contract. Thus it
  refuses with 400 a create from a client that does not send the field.
- The old release does not know the field. Thus it drops the field from a
  request that holds it, and each row that it creates gets the fill value.
  In walkthrough 15, a new client sent `contents` in each create of a
  Parcel, and the 15 parcels that the old release created hold `unknown`,
  the fill value of `parcel-contents-require`.

Before the rollout, change each client so that it sends the field only to
the new release, and so that it sends the field in each create there. Or
move the clients only after the old release stops. After the rollout, find
the rows that hold the fill value, and correct the ones whose value is not
correct.

A retype whose conversion is not total declares its fill value with its
expand step. A later release cannot add or change it, because the expand
step holds it and its ledger digest covers it: the check against the base
refuses the change (ST-GEN-Q24).

## Restarts during a rolling deploy

A pod of the release before a step restarts on the database after the
step's migration. Its schema check accepts what a later step adds, each only
in the exact form that the step gives it, on the table of a declared entity:

- the foreign key of an add of a reference field: on the new nullable column,
  to the primary key of the table of an entity that it knows, with the tenant
  column first when the referenced entity is owned, with no action,
  validated or not yet validated, not deferrable, and named
  `<table>_<column>_fkey`
  (ST-SUP-RP15-LC03). A foreign key on one column refers only to a shared
  entity, whose rows each tenant may read;
- the default of the new column of an add: a constant of a built-in type,
  and no function call (ST-GEN-Q15);
- the CHECK of the new column of an add, validated or not yet validated,
  named `<table>_<column>_check` (ST-SUP-RP15-LC01). Only the owner role,
  which has the DDL rights, can add such a CHECK, so the CPU that an
  accepted CHECK can use is not an attack surface;
- the unique index of an add of a unique field: the tenant column first,
  then the key columns, of which at least one is new, named
  `<table>_<columns>_key` (ST-SUP-RP15-LC01). On a table with row-level
  security every other unique index that the manifest does not name fails
  the check, because a write that fails on it would tell one tenant that
  another tenant holds the value;
- the sync trigger of the expand step of a retype:
  a BEFORE INSERT OR UPDATE row trigger whose function is the fixed
  template of this release, in the schema `stego_steps`, for one column
  that the release before knows and one new column (ST-SUP-RP15-LC02).
  The old column is in no unique key: two values that differ can convert to
  one value, so a retype of a field in a unique key is refused.

The sync trigger takes its direction from the writer, never from a NULL.
The release of the step sets `stego.schema_step` to the IDs of its open
changes with `SET LOCAL` in each transaction that writes. When that marker
names the change, the trigger sets the old column from the new one; else it
sets the new column from the old one. A conversion of an old value that does
not convert gives the fill value of the change, or NULL, and never refuses a
write of the release before. A write that sets both columns to values that
differ is refused. The backfill passes the trigger of its own change with
`stego.backfill_change`, only as the owner role.

A column that the manifest does not list, on any table of the manifest,
must be of a built-in base type of `pg_catalog`, such as `text`, `uuid` or
`integer`: a domain, an enum, a range or a composite type can run a function
on each insert, so it fails the check. Every other change to such a table still fails the check. A release before
this rule refuses these forms: during the first rolling deploy of a step
after it, do not restart the pods of a release that does not have it.

## Contract steps

The contract step of a retype comes in the release after its expand step.
Put it at the end of the schema history:

```yaml
schema_history:
  - {change: note-rank-retype, phase: expand}
  - {change: note-rank-retype, phase: contract}
```

`stego plan` lists its one migration,
`step_<position>_<change ID>_contract`. The migration job runs it, and the
migration first checks, in its own transaction:

- the backfill row of the change is complete, with no failed row;
- the completeness CHECK of the expand step is there with its exact
  definition and validated, so no row of any tenant has the old column set
  and the new one empty;
- while the sync trigger of the change is there, it is enabled (not
  disabled and not for a replica only) and runs the sync function of the
  change, so each write of the release before is copied;
- no process of a release that does not know the change runs. Each process
  of a service reports its release in `stego_schema.releases` every 10 s and
  deletes its report when it stops. A release that does not register the
  expand migration of the change reads the old column, so the step waits for
  it. A report that is older than three of its intervals does not count.

When a check fails, the job exits non-zero, writes no ledger row, changes no
schema and logs why: the change, the rows left in the tenants of the tenant
list, or the version label (`STEGO_SERVICE_VERSION`) and the count of the
processes that still run. Run the migration job of the release before until
its backfill completes, or stop the release before, and run the job again.

Then the step runs each statement in its own short transaction, under a lock
timeout of 1 s, and again after a pause when a lock wait ends at that
timeout, at most 10 times. For a field with a default, it first gives the
new column the default of the field. The expand step added the column with
no default, so the backfill finds each row there that it must fill. The
manifest of the release of the expand step states no default for the column,
so the same transaction gives the column the comment of a relaxed form that
states the default (see [Relax steps](#relax-steps)); the schema check of
that release then accepts the default while the release runs. For a required field it adds
`CHECK (<new> IS NOT NULL) NOT VALID`, validates it, sets NOT NULL and drops
the CHECK. Then it makes the old column nullable. Then one transaction
checks the step again, drops the sync trigger, the completeness CHECK and the
old column with its CHECK and its indexes. Thus a process of the release
before that starts after the check gets an error on its first write of the
old column, and loses no edit. Last, the step drops the function of the
trigger. When a run finds the trigger gone and the old column still there,
for example after a change by hand, it does all the checks again. A run that
stops part way recovers on the next run, and the ledger row comes last. The release of the expand step accepts the schema between
each two statements, so its pods keep running and can restart. The release
before the expand step can no longer run its migration job.

The migration job, as the owner role, deletes the reports that are older
than one day. It passes over a report that a session holds, so a session of
the runtime role cannot stop the job or the reports of other processes.

The runtime role cannot read the reports, but the text of a statement shows
in `pg_stat_activity`, which other sessions of the same role can read. The
runtime library sends the holder of a report as a parameter of the extended
query protocol, so `pg_stat_activity` shows `$1` and not the holder. Do not
set `default_query_exec_mode=simple_protocol` (for example, for PgBouncer in
transaction mode): with the simple protocol, the holders show in
`pg_stat_activity`, and another session of the runtime role can delete the
report of a process with `release_stop`. Use the extended protocol.

Limits: a release on a runtime library before v0.103.0 writes no report,
and an expand step from a postgres-adapter before 6.4.0 made no table of the
reports (ST-SUP-Q126). A contract step of a retype of a field with a default needs postgres-adapter 6.16.0 or later; an earlier one refuses
it.

## The tenant key of each owned table

In a pooled service, each owned table has a foreign key, the tenant key,
from its tenant column to `stego_tenants (tenant_id)`, ON DELETE NO ACTION
and ON UPDATE NO ACTION. Thus a row of a tenant that the tenant list does
not hold cannot be written, and the row of a tenant that has rows cannot be
deleted from the list (retire a tenant; do not delete it). The schema
manifest names the key, `<table>_<tenant column>_fkey`.

The migration job adds each key after the tenant list (step `tenant_keys`),
NOT VALID, under a lock timeout of 1 s and its retry, so it scans no row
under its short lock. Then it validates each key (step
`tenant_keys_validate`), which blocks no read and no write. Under FORCE ROW
LEVEL SECURITY, PostgreSQL validates a foreign key as the owner role with a
query that sees only the rows of one tenant. Thus, in the same transaction,
the job revokes SELECT on the table from the owner role, so PostgreSQL reads
each row past row-level security, and grants it again. No other session
sees this.

When a row of a tenant that the tenant list does not hold is in the table,
the validation fails, and the job exits non-zero and logs which table and
key. It names no tenant. Provision the tenant, or remove its rows, then run
the job again. A database of a release before the key can hold such rows,
because the list was not written then. To find them, as a role that may
read past row-level security:

```sql
SELECT DISTINCT o.tenant_id FROM public.<table> o
WHERE NOT EXISTS (SELECT 1 FROM public.stego_tenants t WHERE t.tenant_id = o.tenant_id);
```

A release before the tenant key does not accept it in its schema check, so
after the job of a release with the key, roll back only to a release that
has it too.

## The job lock of the migration job

The migration job holds a session advisory lock, the job lock, from its
start to its backfill step. A second job of the same database waits for the
first. PostgreSQL gives an advisory lock to each role that can connect to
the database, with no other privilege. Thus each role with CONNECT on the
database, the runtime role too, can take the job lock and stop the migration
jobs until it releases the lock. This is a known risk (review of PR #295,
I1), and STEGO does not prevent it.

To make the risk small:

- Give CONNECT on the database of the service only to the roles that must
  connect to it: the login of the migration job, the runtime role and the
  worker role. Revoke CONNECT from PUBLIC.
- Do not give CONNECT to the confined roles of STEGO, such as the outbox
  relay role and the idempotency purge role, on a database that they do not
  use.
- A job that waits for the job lock longer than its time limit fails with
  "another migration job holds the job lock". Find the session that holds
  the lock, and stop it if it is not a migration job:

  ```sql
  SELECT a.pid, a.usename, a.application_name, a.backend_start
  FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid
  WHERE l.locktype = 'advisory' AND l.granted
    AND l.classid = 1937007983 AND l.objid = 1785684555 AND l.objsubid = 2;
  ```

## The check against the base

`stego compat --base <ref>` checks the declaration against the declaration at
the base ref. The check takes the declaration at the base ref as the version
that runs now. A release that is not deployed before the next one is the
operator's risk. See [stego compat](compat.md).
