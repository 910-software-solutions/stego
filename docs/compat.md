# stego compat

`stego compat` tells you, before a merge, whether a change to `service.yaml`
can run beside the version of the service that runs now, on a database that
has rows.

```sh
stego compat --base main
stego compat --base main --json
```

## The version that runs now

STEGO cannot see production. The check takes the declaration at the base ref
as the version that runs now. In the change gate, the base ref is the base of
the pull request. The check reads `service.yaml` and the record
`.stego/state.yaml` at that ref from the repository of the service.

A release that is not deployed before the next one is the operator's risk.
If you skip a release in production, the check did not compare your change
with the version that really runs.

## What the check refuses

When the base ref has no record, no release of the service has run, and the
check accepts any stored shape.

When the base ref has a record, the check refuses:

- A declaration at the base ref that is not the declaration that its record
  names. Run `stego apply` on the base and commit the record.
- A change to the stored shape of an entity of the base that no schema step
  declares: a new, removed or retyped field, a new required field, a
  new entity, a removed entity, or a new invariant of kind `unique`.
- A schema history that does not start with the steps of the base, in the
  same order and unchanged.
- A schema change of the base that the head removes or changes, also by a
  new fill value of a retype: its expand step holds the fill value
  (ST-GEN-Q24).
- A schema change that gets its expand step and its contract step in one
  release.
- A change to `001_initial` or to the schema marker that no schema step
  declares. The check generates both for the base and for the head, with
  every schema step undone, and compares them table by table. This finds a
  new order of the fields, a field marked `pii` or `secret` that leaves a
  search index, and a change to the indexes that the collections give an
  entity of the base: a collection that starts or stops listing it, a new
  scope or implicit field that has no search index, or a changed upsert key.
  No kind of schema change builds such an index yet. A collection change
  that gives no index, and a change of permissions, are accepted. When
  generation does not carry out a kind of schema change of the declaration
  yet, the check compares the indexes that the collections describe.
- A new schema step when the base runs postgres-adapter before 6.1.0. Deploy
  a release with postgres-adapter 6.1.0 or later first.

The check also holds the API that apps use (ST-GEN-INV46, ST-DECL-INV129). It
refuses a release that takes something out of a major version of the API, and one
that stops a version before its last day. See
[Versions of an API](api-versions.md).

The check also holds the permanent ID of the service, each entity, each field
and each command, query, worker and controller (ST-GEN-INV44). It refuses an ID of the base that the head does not have
or changed, an `id` that the base does not have, and a new thing with an ID
that a drop or a schema change used up. A worker that consumes a destination
goes only when the base sends nothing to that destination any more. See
[Remove a worker](workers.md#remove-a-worker).

A new name with no `id` looks like a removal. So a fault that names a `drop`
first gives the `id` line to write. Declare the `drop` only when the values can
go, because its contract step deletes them for good. See
[Give a field or an entity a new name](schema-changes.md#give-a-field-or-an-entity-a-new-name).

Each fault names the entity, the field, the rule and the schema change and
phase to declare. See [schema changes](schema-changes.md).

## What the check warns of

A field that is public in the base and `pii` or `secret` in the head gets a
warning. It names the field, and each store that can still hold an old value
of it, with the retention of each. The warning changes no exit status. With
`--json` it is in the member `warnings`. `stego plan --base <ref>` and
`stego apply --base <ref>` print it too. See [Make a public field
personal](schema-changes.md#make-a-public-field-personal).

`stego apply --base <ref>` and `stego plan --base <ref>` run the same check
before they plan, and write nothing when it refuses. Their flag `--strict`
does not change the check: it also refuses a secret source of an environment
variable that the base of the service does not wire (see
[delivery](delivery.md)).
`stego validate` and `stego plan` also warn when the sign-off of a fill counts only
because of a key that the change adds to `SIGNERS`; with `--strict` this is a fault.
`stego plan --strict` also refuses a plan that would change a generated file; see
[the checks of a pull request](../README.md#the-checks-of-a-pull-request).

From STEGO 3.264.0, `stego compat` also runs the declaration checks of
`stego validate` on the head. Each error of `stego validate` is a fault of
the rule `ST-DECL-UC01`, such as `stego validate refuses the head:
[schema-change-total] ...`. Thus compat never says `No fault` for a head
that `stego plan` and `stego apply` refuse for a declaration fault, such as
a retype whose conversion is not total. A fill with no evidence or no
sign-off stays a warning of validate, so compat does not refuse it; plan
and apply refuse it. When compat cannot run these checks because the
registry does not resolve or load, it writes a note with the cause class
`registry` on standard error, and after `No fault` it says that the result
holds only the compatibility with the base. Then run `stego validate`.
From STEGO 3.269.0, when compat cannot run these checks for any other
cause, such as a `fill.yaml` that does not parse, it exits 2 with the cause
class `fill` or `declaration`, and never says `No fault`. The error text
stays out of its output; run `stego validate` to see the cause.
The exit code is 0 with no fault, 1 with a fault, and 2 for a usage error, a ref that it cannot read, or a check of validate that it cannot run for a cause other than the registry.

compat also warns on standard error when the head can refuse a request that
the base serves: the mode of `rate_limits` changes from `report` or `none` to
`enforce`, or a limit of the service or of a route is lower than at the base.
It is no fault and does not change the exit code. Tell the clients before you
deploy it; see [limit requests](commands-queries-workers.md#limit-requests).
compat does not read `STEGO_RATE_LIMITS`, which a deployment can set.

The check reads the record of the base, not the out folder. `stego apply`
writes a missing generated file again with no flag, and refuses only a
generated file that was edited by hand.

## What compat trusts

`stego compat` generates nothing for its faults. For the check of a released
migration body (ST-GEN-INV38), it reads the record `.stego/state.yaml` of the
head and the generated `out/.../migrate.go` as they are committed. An author
can change both by hand, so that they agree with each other and not with the
generator. Then compat finds no fault.

So compat also generates the head when it can, and compares the result with
the committed `migrate.go` and its digest in the record. When they are not the
same, compat writes a warning on standard error that names the file and
`stego plan --base <ref>`. The warning does not change the faults, the JSON
output or the exit status. When compat cannot generate the head, such as with
no registry, it writes a note that it did not compare. The note gives only a
cause class, `registry` or `generation`, and never the error text. Run
`stego plan --base <ref>` to see the cause.

compat also writes a warning for each role that the head takes out of
`tenancy.members.roles`, and for another admin relation: a person who has the
role keeps it, so take it from each person before the release (see
[Let several people share one tenant](tenant-members.md)).

To generate the head, compat does what `stego plan` does: it resolves the
registry, which can clone it into your cache, and runs `go list` on the fills.
It writes nothing in the service folder.

## In CI

Use `stego plan --base <ref>` as the gate of ST-GEN-INV38 in CI, with the base
of the pull request or the tag of the running release as `<ref>`.
`stego plan --base` generates the head again and checks the files that it
generates, not the committed files. Run `stego compat --base <ref>` too when
you want its faults as JSON, but do not use it as the only gate.

```sh
stego compat --base "$BASE" --json
stego plan --base "$BASE"
```

## Exit status

- 0: no fault.
- 1: one or more faults.
- 2: a usage error, or a base ref that the check cannot read.
