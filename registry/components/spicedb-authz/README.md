This component generates the per-service authorization wiring of a service
that binds authorization to SpiceDB, on top of the runtime library
github.com/910-software-solutions/stego/registry/runtime/authz. The ports, the SpiceDB provider, the consistency
floor, the relay, the revocation records and the handle are in the runtime
library.

From the declaration's authorization setting, its entities and its schema,
the component generates the package internal/authz with:

- Schema, the service's .zed schema with the floor marker definition
  stego_floor { relation marker: stego_floor } added, so the author never
  writes it, and the same text as schema.zed. Generation never writes the
  schema to the provider;
- ServiceMark, the one empty definition of Schema that names the service by its
  permanent ID, such as stego_service/sorders. By it the migration job refuses
  the SpiceDB of another service. A service whose name is not its ID also has
  its name there, in a comment that only tells a person. Give each service its own SpiceDB: see "One SpiceDB for
  each service" in docs/operations.md;
- Operations, the permission of each operation of each collection, or the
  reason of a public operation;
- one resource function for each protected entity, which builds the
  tenant-qualified resource ID through the runtime's NewResource;
- one tuple function and one write function for each entity with
  relationships, which enqueue the touches and deletes of a row through
  the handle in the row's transaction;
- Migration, which adds authz_token to each protected table, creates the
  revocation floor authz_floor and the revocation records with the
  runtime's Migration, and grants the outbox worker role UPDATE on
  authz_token only;
- NewRelay, which builds the relay with the owning table of each protected
  resource type and the delivery alert bound, runs its start-up check of
  the floor marker, and registers the destination authz on the outbox
  worker: idempotent, must land, with its state hook;
- Watch, which runs the late-revocation alert of the relay at the watch
  interval.

The settings are alert_bound (default 5s), the delivery alert bound of a
revocation, and watch_interval (default 1s), the time between two reads of
the oldest age of the authz outbox messages. The alert bound is at most 10m,
and the watch interval is from 100ms to the alert bound (ST-SUP-RC29-OC24).

The component needs pooled tenancy with the tenant column tenant_id: every
resource ID at the provider is tenant-qualified, and the relay stores the
token on the owning row by tenant_id.

The stage is ga. On the runtime data path the service's main makes the
authorization runtime with NewRuntime for the generated commands and queries,
and its migration job runs Migration and then WriteSchema before the service
starts. After the last WriteSchema the job waits until SpiceDB serves each
name of Definitions, at most about 30 s, and fails when it does not, so a new
resource type is served from the first request of the release. A read or a
write that SpiceDB cannot decide now answers 503 with Retry-After, a refusal of
SpiceDB answers 500, and the log names the cause (ST-SUP-Q140). In the worker
mode the service runtime runs the relay on the relay role, which writes the
relations of each committed write to the provider, and the watch of the relay.
