# Worker grants in each tenant

To declare a worker and write its fill, see
[Commands, queries and workers](commands-queries-workers.md#declare-a-worker).

A worker of a pooled service with tenant provisioning acts in a tenant through
its own relation on the tenant resource. The schema of the service gives the
type `tenant` one relation `worker_<worker name in snake case>` of the subject
type `service_account` for each declared worker (ST-SUP-RC35-OC13).

A worker fill can stage an effect for a value of an entity in its `reads`,
which its own permission decided; a command fill cannot (ST-SUP-RP10-LC53).

## Who writes the tuples

- Provision writes the tuple of each declared worker in the new tenant.
- Retire deletes the tuple of each declared worker in the retired tenant. It
  always does this.
- The controller mode runs the job `worker-tuples` at start and then once an
  hour. The job writes the missing tuples of the declared workers in each active
  tenant. It deletes the tuples of each relation `worker_<name>` that no
  declared worker gives. A tenant whose tuples are correct gets no write.

Do not write these tuples by hand. A relation of the type `tenant` whose name
starts with `worker_` is reserved for the declared workers.

## The release identity row

The migration job writes one release identity row last: the release (the name
of the last migration) and the workers digest. The workers digest is the
SHA-256 of the sorted worker names. `stego plan` shows it in a `note:` line.
`stego validate` and `stego plan` also warn when the sign-off of a fill counts only
because of a key that the change adds to `SIGNERS`; with `--strict` this is a fault.
`stego plan --strict` also refuses a plan that would change a generated file; see
[the checks of a pull request](../README.md#the-checks-of-a-pull-request).

The job `worker-tuples` changes tuples only when this row is the identity of
its own binary. Retire deletes the tuples of undeclared workers only under the
same condition. During a rollout, or after a rollback, a controller of another
release writes nothing and logs one notice
(`command.worker_tuples.fenced`) with both identities. Thus an old controller
never deletes the tuple of a worker that the new release adds.

## One service owns its schema

One service owns its SpiceDB schema and its definition `tenant`. The migration
Job refuses the SpiceDB of another service (see [One SpiceDB for each
service](operations.md#one-spicedb-for-each-service)). Two services
must not share one definition `tenant`: the reconcile of each service would
delete the worker tuples of the other service.

## Remove a worker

A worker with the trigger `every` goes in one release: remove the worker, its
fill and its relation `worker_<name>` from the schema. A run that is under way
ends, or gives up its lease.

A worker with the trigger `consumes` can still have messages that wait. Remove
it in two releases, so that no message is lost:

1. Remove what sends to it: the effects of the commands and workers for its
   destination, or the subscription. Keep the worker. Deploy.
2. When the worker is ready to remove, remove the worker, its fill and its
   relation from the schema. Deploy.

You declare nothing else. STEGO knows from the declaration that nothing sends
to the worker any more, and the worker works off what waits. For a message of
a sender that is gone, it decides the permission that the sender had, so keep
that permission in the schema until step 2.

The worker mode tells you when the worker is ready, in its log and its
metrics:

- The line `worker.retiring` comes once a minute while messages are open:
  `send-emails is retiring: 3 waiting, 1 failed. Not ready to remove`. When
  none is open, it says `Ready to remove`, and comes again each hour.
- The gauge `outbox.open` gives the count of open messages by `destination`
  and by `state`, `waiting` or `failed`.

A failed message is a parked one: it waits for a person and is never deleted
without a decision. Correct the cause and send it again with `not_acted`, or
drop it with `discarded` (see
[See and resolve the parked messages](commands-queries-workers.md#see-and-resolve-the-parked-messages)).

A service with tenant provisioning can do this for every tenant at once, on
the permission of Retire:

```
POST <base path>/stego/retiring/<destination>:resolve
{"resolution": "not_acted", "count": 5}
```

- `count` is the number of failed messages that you saw. When it is another
  one now, the answer is 409 with the number in `failed`, and nothing changes.
- The call takes only the messages that had failed when it counted them. A
  message that fails later is never dropped by it.
- One call resolves at most 500 messages. While the answer has a `next`, call
  again with `{"resolution": "not_acted", "next": "<next>"}` and no `count`.
- The answer gives `resolved`, and `failed`, the number that has failed now.
  When it is not 0 at the end, look at the new ones and start again.
- Each message gets its audit row `resolve-parked-message` in its own tenant.
- The route works only for a job that retires: 409 for each other one.

You cannot remove a worker too early. The migration job of each release reads
the record of the environment at its step `jobs_drained`, before it changes
anything. It stops with the fault `outbox.job_not_drained` when:

- the last release of this environment still sends to the worker, such as in
  an environment that did not get the release of step 1;
- a message waits or failed. The release that runs goes on and works the
  waiting ones off. Run the job again when it says ready.

The messages of a retired tenant stay in the database, are counted apart, and
stop nothing.

The same rule holds for each destination, such as one of the setting
`destinations` of `https-destination`. The change events of `kafka-producer`
and the after slots have no sender in the declaration, so for them the job
reads only the open messages.

The migration job also deletes the tuples of a removed worker before it writes
the schema, so the worker and its relation go in the same release.

When a pod of the release before sends a message during the rollout of step 2,
no worker is left for it. The worker mode then writes the WARN line
`outbox.stranded` with the destination and the count. Deploy the last release
that has the worker again, let it work the message off, and then deploy step 2.
