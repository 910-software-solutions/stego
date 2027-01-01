# Commands, queries and workers

This page tells you how to declare commands, queries, workers and
observations in `service.yaml`, and how to write their fills. It also tells
you how to give the protobuf messages of the commands (`proto_files`).

- A **command** is a change that your own code makes in one transaction, such
  as "place an order". The runtime decides the permission of the caller
  before your fill runs.
- A **query** is a read that your own code makes, in a read-only transaction.
- A **worker** is background work that your own code does at an interval, or
  for each message that a command or another worker stages.
- An **observation** is a typed signal that a fill can emit, such as "the
  stock of an item is low".

Each command, query and worker names one fill. The fill is the Go package in
`fills/<fill name>/`. STEGO generates the HTTP handler, the transaction, the
permission decision, the audit row and the typed contract that the fill
implements.

## The example service

The example is the service `inventory`. It has warehouses, stock items and
orders. The create of a warehouse is `public`, with a reason: this is the
choice of the example, because a new warehouse has no parent resource to
decide on. It is not the usual setting. Give each operation the permission
that your schema needs. The example declares:

- The command `place-order`, which reserves stock for a draft order and stages
  a message for the fulfillment worker.
- The command `grant-clerk`, which writes a relationship in SpiceDB.
- The list query `open-orders` and the get query `order-summary`.
- The worker `fulfill-orders`, which consumes the messages of `place-order`.
- The worker `low-stock-scan`, which runs every minute and emits the
  observation `low_stock`.
- The worker `ship-orders`, which runs every minute, creates one shipment for
  each fulfilled order and marks the order `shipped`.

The entity `Warehouse` declares the relationship `manager` with
`subject_source: caller`: the runtime makes the caller of the create the
manager of the new warehouse. Declare such a relationship in the first release
of an entity when you may at a later time limit its rows to their creator. No
later step can give it to the rows that are there (see [Who writes the
relations of a new row](fills.md#who-writes-the-relations-of-a-new-row)).

A test of the STEGO repository runs `stego validate` on this declaration,
with the schema and the proto file below (ST-STD-DOCS-R02). Each smaller
part of a declaration on this page is a part of this declaration.

```yaml
kind: service
name: inventory
archetype: rest-crud
language: go
base_path: /api/inventory/v1
error_type_base: https://errors.example.test/inventory/

tenancy:
  kind: pooled
  key: tenant_id
  provisioning: {resource_type: service, provision: provision, retire: retire, admin: admin}
authorization:
  provider: spicedb
  schema_path: authz/schema.zed
  subject_from_identity: user
audit:
  level: change
rate_limits:
  mode: enforce                        # enforce, report or none
  caller: {rate: 20/s, burst: 200}     # one person or one program
  tenant: {rate: 200/s, burst: 1000}   # all callers of one tenant together

entities:
  - name: Warehouse
    resource_type: warehouse
    permissions: {create: public, read: view, list: view, update: manage, delete: manage}
    public_reasons: {create: a new warehouse has no resource to decide on before it exists}
    relationships:
      - {relation: manager, subject_source: caller, subject_type: user}
    fields:
      - { name: code, type: string, unique: true, min_length: 2, max_length: 16 }
  - name: StockItem
    resource_type: stock_item
    permissions: {create: public, read: view, list: view, update: edit, delete: manage}
    public_reasons: {create: a new stock item is decided on edit of its warehouse through the reference warehouse_id}
    references:
      warehouse_id: {relation: warehouse, permission: edit}
    fields:
      - { name: warehouse_id, type: ref, to: Warehouse }
      - { name: sku, type: string, min_length: 3, max_length: 40 }
      - { name: quantity, type: int32, min: 0, max: 1000000 }
      - { name: reserved, type: int32, min: 0, max: 1000000, default: 0 }
  - name: Order
    resource_type: order
    permissions: {create: public, read: view, list: view, update: edit, delete: manage}
    public_reasons: {create: a new order is decided on edit of its warehouse through the reference warehouse_id}
    references:
      warehouse_id: {relation: warehouse, permission: edit}
    fields:
      - { name: warehouse_id, type: ref, to: Warehouse }
      - { name: status, type: enum, values: [draft, placed, fulfilled, shipped], default: draft }
      - { name: total_units, type: int32, min: 0, max: 1000000, default: 0 }
  - name: OrderLine
    references:
      order_id: {permission: edit}
    fields:
      - { name: order_id, type: ref, to: Order }
      - { name: sku, type: string, min_length: 3, max_length: 40 }
      - { name: quantity, type: int32, min: 1, max: 1000000 }
  - name: Shipment
    resource_type: shipment
    permissions: {create: ship, read: view, list: view, update: manage, delete: manage}
    references:
      order_id: {relation: order, permission: ship}
    fields:
      - { name: order_id, type: ref, to: Order, unique: true }
      - { name: units, type: int32, min: 0, max: 1000000 }

collections:
  warehouses:
    entity: Warehouse
    operations: [create, read, list]
  warehouse-stock:
    entity: StockItem
    scope: { warehouse_id: Warehouse }
    operations: [create, read, update, list]
  warehouse-orders:
    entity: Order
    scope: { warehouse_id: Warehouse }
    operations: [create, read, list]
    rate_limits:
      default: {caller: {rate: 10/s, burst: 50}}   # each operation of the collection
      create: {caller: {rate: 60/m, burst: 20}}    # this operation

commands:
  - name: place-order
    writes: [Order, StockItem]
    reads: [Warehouse]
    resource_type: order
    permission: edit
    resource_member: order_id
    fill: place-order
    route: POST /orders/{order_id}/place
    effects:
      - {name: fulfill, destination: fulfillment}
    refusals:
      - {name: short_stock, code: stock.short, status: 409}
      - {name: not_draft, code: order.not_draft, status: 409}
    lists:
      - name: stock-of-warehouse
        entity: StockItem
        filter:
          - {field: warehouse_id, op: equals, param: warehouse_id}
    waits_for_own_writes: true
  - name: add-order-line
    writes: [OrderLine]
    reads: [Order]
    resource_type: order
    permission: edit
    resource_member: order_id
    fill: add-order-line
    route: POST /orders/{order_id}/lines
    lists:
      - name: lines-of-order
        entity: OrderLine
        filter:
          - {field: order_id, op: equals, parent: true}
  - name: grant-clerk
    writes: [Warehouse]
    resource_type: warehouse
    permission: manage
    resource_member: warehouse_id
    fill: grant-clerk
    route: POST /warehouses/{warehouse_id}/clerks
    relationships_written: [warehouse#clerk]
    rate_limit: {caller: {rate: 100/h, burst: 20}, tenant: {rate: 500/h, burst: 100}}

queries:
  - name: open-orders
    reads: [Order]
    resource_type: order
    permission: view
    fill: open-orders
    route: GET /open-orders
  - name: order-summary
    reads: [Order]
    resource_type: order
    permission: view
    resource_member: orderId
    fill: order-summary
    route: GET /orders/{orderId}/summary
    rate_limit: {unlimited: true, reason: the displays of a warehouse read it each second}

workers:
  - name: fulfill-orders
    trigger: consumes fulfillment
    writes: [Order, StockItem]
    resource_type: order
    permission: fulfill
    fill: fulfill-orders
  - name: low-stock-scan
    trigger: every 1m
    writes: [StockItem]
    resource_type: stock_item
    permission: scan
    fill: low-stock-scan
    lists:
      - name: low-items
        entity: StockItem
        filter:
          - {field: quantity, op: less_than, value: 10}
  - name: ship-orders
    trigger: every 1m
    writes: [Order, Shipment]
    resource_type: order
    permission: ship
    fill: ship-orders
    lists:
      - name: fulfilled-orders
        entity: Order
        filter:
          - {field: status, op: equals, value: fulfilled}
      - name: shipments-of-order
        entity: Shipment
        filter:
          - {field: order_id, op: equals, param: order_id}

observations:
  - name: low_stock
    kind: event
    severity: warn
    fields:
      - {name: level, type: "enum(low | empty)"}
      - {name: free, type: "measure(1, 0..1000000)"}
    emitted_by: [low-stock-scan]

experimental_acceptances:
  - {component: worker, accepted_until: 2027-03-31, reason: the fulfillment worker reacts to placed orders}

overrides:
  postgres-adapter: { schema_generation: tables-v1 }
  command: { proto_files: [{path: proto/inventory.proto, import_path: inventory.proto}] }
```

The SpiceDB schema is at `authz/schema.zed`:

```zed
definition user {}

definition service {
	relation operator: user
	relation admin: user
	permission provision = operator
	permission retire = operator
}

definition warehouse {
	relation manager: user
	relation clerk: user
	permission view = manager + clerk
	permission edit = manager + clerk
	permission manage = manager
}

definition stock_item {
	relation warehouse: warehouse
	permission view = warehouse->view
	permission edit = warehouse->edit
	permission manage = warehouse->manage

	relation tenant: tenant
	permission fulfill = tenant->worker_fulfill_orders
	permission scan = tenant->worker_low_stock_scan
}

definition order {
	relation warehouse: warehouse
	permission view = warehouse->view
	permission edit = warehouse->edit
	permission manage = warehouse->manage

	relation tenant: tenant
	permission fulfill = tenant->worker_fulfill_orders
	permission ship = tenant->worker_ship_orders
}

definition shipment {
	relation order: order
	permission view = order->view
	permission edit = order->edit
	permission manage = order->manage

	relation tenant: tenant
	permission ship = tenant->worker_ship_orders
}

definition service_account {}

definition tenant {
	relation worker_fulfill_orders: service_account
	relation worker_low_stock_scan: service_account
	relation worker_ship_orders: service_account
}

definition outbox_destination {
	relation operator: user
	permission resolve = operator
}
```

The messages of the commands are at `proto/inventory.proto`:

```proto
syntax = "proto3";

package inventory.v1;

// PlaceOrderRequest places a draft order: it reserves the stock of one item.
message PlaceOrderRequest {
  string order_id = 1;
  string stock_item_id = 2;
  int32 quantity = 3;
}

message PlaceOrderResponse {
  string order_id = 1;
  string status = 2;
  int32 total_units = 3;
}

// AddOrderLineRequest adds a line to an order.
message AddOrderLineRequest {
  string order_id = 1;
  string sku = 2;
  int32 quantity = 3;
}

message AddOrderLineResponse {
  string order_line_id = 1;
  int32 lines = 2;
}

// GrantClerkRequest makes a user a clerk of a warehouse.
message GrantClerkRequest {
  string warehouse_id = 1;
  string user = 2;
}

message GrantClerkResponse {
  string warehouse_id = 1;
}
```

## The messages of the commands: proto_files

The request and the response of a command are protobuf messages. For the
command `place-order`, STEGO looks for the messages `PlaceOrderRequest` and
`PlaceOrderResponse`: the command name in upper camel case, then `Request` or
`Response`.

Put the messages in one or more proto files in your project. Name each file
in the setting `proto_files` of the component `command`:

<!-- excerpt -->
```yaml
  command: { proto_files: [{path: proto/inventory.proto, import_path: inventory.proto}] }
```

- `path` is the path of the file from the project folder.
- `import_path` is the name that other proto files use to import this file.

The rules:

- Each file is proto3.
- A file holds messages only. It has no `service`. `stego validate` refuses a
  file with a service: `the proto file inventory.proto declares a service;
  the command messages hold messages only`.
- Two files do not declare a message with the same name.
- Do not give `proto_files` when the declaration has no command. Validate
  refuses it.
- You do not need `option go_package`. STEGO puts the Go code of the messages
  in the package `out/commands`, beside the command contract.

The body of a command request is the JSON form of the request message
(protojson). The JSON field names are in lower camel case, such as
`{"stockItemId": "...", "quantity": 2}`. protojson also accepts the proto
field names, such as `stock_item_id`.

### A secret member

Mark each member that holds a secret, such as a PIN in a request or an API
key in a response, with the standard protobuf option `debug_redact`. Without
the mark, STEGO does not know that the member is a secret: the generated CLI
gives it a flag, which puts the value in the shell history and the process
list. `stego validate` warns (`unmarked-secret-member`) of a request member
that has the name of a secret field of an entity that the command writes and
has no mark.

For example, write `string pin = 2 [debug_redact = true];` in the request
message `IssueKeyRequest` and `string api_key = 1 [debug_redact = true];` in
the response message `IssueKeyResponse`. The fill makes the API key with
`command.NewToken(32)` (from runtime v0.163.0), never from an ID or the time
(see [The imports of a fill](fills.md#the-imports-of-a-fill)). A secret in a
response is only for a secret that the command issues: the stored answer
keeps it for the retention of the idempotency key, sealed with the key ring,
and a retry with the same key gets it again. Never put a secret field of an
entity in a response.

From rest-api 4.22.0, cli-application 1.13.0 and command 1.16.0:

- The OpenAPI document gives the member `x-sensitive: true`, and the format
  `password` for a string. A member of a request body is also `writeOnly`.
- The generated CLI gives no flag to a secret request member. Give it in
  `--body FILE`. A command whose answer holds a secret member is Sensitive:
  it writes the answer only to `--output-file FILE`.
- The service reads the key ring (`STEGO_SECRET_KEY_RING_FILE`), as for a
  secret field. The ring keys the fingerprints of the idempotency keys and
  seals the stored answers. Thus a stored API key and the fingerprint of a
  body with a PIN are not in clear in the table `idempotency_keys`.

From rest-api 4.23.0, cli-application 1.15.0 and runtime v0.160.0:

- A command whose answer holds a secret member at any depth is Sensitive,
  also when the member is deeper than the OpenAPI document shows.
- A secret member cannot be a path parameter. Generation refuses the route,
  because the URL goes in access logs. Give the member in the body.
- A Sensitive command refuses `--output-file -`: its answer never goes to
  stdout.
- The CLI refuses a `--body FILE` that holds a secret member when the group
  or other users have access to the file. Use `chmod 600 FILE`.
- The runtime refuses to serve a command with a secret member when the
  service has no key ring.

The mark also works in nested messages, lists and maps. Other tools, such as
the debug output of C++ and Java, also hide a member with this mark.

## Declare a command

<!-- excerpt -->
```yaml
commands:
  - name: place-order
    writes: [Order, StockItem]
    reads: [Warehouse]
    resource_type: order
    permission: edit
    resource_member: order_id
    fill: place-order
    route: POST /orders/{order_id}/place
    effects:
      - {name: fulfill, destination: fulfillment}
    refusals:
      - {name: short_stock, code: stock.short, status: 409}
      - {name: not_draft, code: order.not_draft, status: 409}
```

| Key | What it is |
|---|---|
| `name` | The name, in lower case with hyphens. It is unique among the commands, queries and workers. |
| `writes` | The entities that the fill can read and write. The fill cannot reach other entities. |
| `reads` | The entities that the fill can only read. An entity is in `writes` or in `reads`, never in both. Optional. |
| `resource_type` | The SpiceDB type of the row on which the runtime decides the permission. One entity has this type. |
| `permission` | The permission that the caller must have on that row. |
| `resource_member` | The field of the request message that holds the ID of that row. |
| `route` | `POST` and a path under `base_path`. |
| `fill` | The name of the one fill. |
| `refusals` | The refusals that the fill can return. Optional. |
| `effects` | The messages that the fill can stage, each with a destination and a name. Optional. |
| `relationships_written` | The SpiceDB relations that the fill can write, as `resource_type#relation`. Optional. |
| `retry_on_conflict` | How many times the runtime runs the fill again after a write conflict: 0 to 3. The default is 0. |
| `lock_timeout` | How long a statement waits for a row lock: from `100ms` to `10s`. The default is `2s`. |
| `rate_limit` | The limit of its route, in place of that of the service. See [Limit requests](#limit-requests). Optional. |
| `waits_for_own_writes` | `true` makes the command wait, before its decision, until the relay wrote the relationships of the caller's own earlier writes. The default is `false`. See [See your own earlier writes in a later command](#see-your-own-earlier-writes-in-a-later-command). Optional. |

### The route and the resource member

Each path parameter of the route is a string field of the request message.
The runtime copies the path value into that field. The status of a success
comes from the last segment of the path:

- When the last segment is a parameter, such as `/orders/{order_id}`, or has
  a colon, such as `/orders/{order_id}/stock:reserve`, the command answers 200.
- When the last segment is a plain word, such as `place` in
  `/orders/{order_id}/place`, the command creates a resource and answers 201.

The resource member is a string field of the request message. Give the proto
field name (`order_id`) or the JSON name (`orderId`). Both are accepted.

Before the fill runs, the runtime reads the row with this ID and decides the
permission of the caller on it. If the caller does not have the permission,
the answer is 404, and the fill does not run.

When `writes` holds the entity of this row, a request that changes the row
names the version of it, as an update does. The fill does nothing for this:

- The request sends the version in `If-Match`, or over gRPC in the metadata
  `if-match`. Another version than the row has now gives 412
  `row.version_changed`, and the fill does not run.
- When the request names no version and the fill updates or deletes the row,
  the answer is 428 `row.version_required`, and nothing changes. A command that
  only reads the row, or writes other rows, needs no version.
- The answer gives the new version in `ETag`, or in the metadata `etag`.

The runtime holds the row from its decision to the end of the transaction, so
no other request changes it in between. The answer of a query gives the version
when its fill puts the member `Version` of the row in it. See [The version of a
row](row-versions.md).

Note: a query takes its resource member in lower camel case only. See
[Declare a query](#declare-a-query).

### A command with no resource member

A command whose `resource_type` is the resource type of the tenant
provisioning, such as `service`, and that names no `resource_member`, creates
rows with no parent. The runtime decides its permission on the service-level
resource of the tenant of the request. Its SpiceDB ID is tenant-qualified:

```text
service:<base64url of the tenant ID>/<base64url of the service name>
```

base64url has no padding. For the tenant `acme` of the service `fulfilment`,
the ID is `service:YWNtZQ/ZnVsZmlsbWVudA`. A grant on `service:fulfilment`,
with no tenant, is not a grant in a tenant: the command answers 404. Only
Provision, Retire, the tenant list and the opening of a tenant
are decided on `service:<service name>`.

SpiceDB knows a person by their account, a random UUID that the service makes
(see [Accounts](tenant-members.md#accounts)).

The first grant in a new tenant comes from Provision. Declare the relation
with `admin` in `tenancy.provisioning`, such as
`{resource_type: service, provision: provision, retire: retire, admin: admin}`.
Then Provision takes the first administrators of the tenant in its body:

```bash
curl -X POST https://<host>/api/inventory/v1/stego/tenants \
  -H "Authorization: Bearer $OPERATOR_TOKEN" \
  -H 'Idempotency-Key: "provision-acme"' \
  -d '{"tenant_id":"acme","admins":[{"subject":"dora"}]}'
```

Provision writes the grant `admin` of each person on the tenant-qualified ID,
in its transaction. The service serves these tenant routes under its base
path:

| Route | What it does | Permission on `<resource type>:<service name>` |
|---|---|---|
| `POST <base path>/stego/tenants` | Provision: adds the tenant, with its first admins and workers. | `provision` |
| `POST <base path>/stego/tenants/{tenantId}/retire` | Retire: stops the tenant. The rows stay. | `retire` |
| `GET <base path>/stego/tenants` | Lists the tenants, with `limit` and `cursor`. Served only when the schema declares `permission list_tenants`. | `list_tenants` |
| `POST <base path>/stego/my-tenants` | Opens a new tenant, with the caller as its administrator. Served only when the declaration gives `self_service` (see [Let several people share one tenant](tenant-members.md)). | the permission of `self_service`, such as `open_tenant` |
| `POST <base path>/stego/tenants/{tenantId}/admins` | Sets the administrators of the tenant. See [Let several people share one tenant](tenant-members.md). | `provision` |
| `GET <base path>/stego/my-tenants` | Lists the tenants that the caller belongs to. | none: each signed-in person reads their own list |

For example, to retire the tenant `acme`:

```bash
curl -X POST https://<host>/api/inventory/v1/stego/tenants/acme/retire \
  -H "Authorization: Bearer $OPERATOR_TOKEN" \
  -H 'Idempotency-Key: "retire-acme"'
```

A retire is for good. The tenant ID stays in the tenant list as retired, so
a later provision of the same ID answers 409 with the code `tenant.retired`,
and no route, worker or subscription of the service acts in that tenant
again. (A provision of an ID that is active answers 409 with the code
`tenant.provisioned`.) To serve the same customer again, provision a new
tenant ID. A retire changes only the service that gets it: retire the tenant
in each service of the chain.

With more than one API replica, a Provision or a Retire reaches the other
replicas within 5 seconds (`tenant.MaxGateAge`): in that time another replica
can still refuse the new tenant with 403 `tenant.not_provisioned`, or admit
a request of the retired tenant, which then runs to its end. Thus a retire
is done 5 seconds plus the longest request time after it answered. See
[Provision or retire a tenant on more than one replica](operations.md#provision-or-retire-a-tenant-on-more-than-one-replica).

The
[rpc-service guide](../registry/archetypes/rpc-service/README.md#tenants-and-the-first-grant)
gives the rules of `admins`, the operator's own grant and how to write later
grants.

### Idempotency

Each request of a command must have the header `Idempotency-Key`.

- With no key, the answer is 400 with the problem type
  `idempotency-key-missing`.
- With a key that is not one structured string of 1 to 255 characters, such
  as `abc` with no double quotes, the answer is 400 with the problem type
  `idempotency-key-invalid`. Put the key in double quotes, such as `"k-1"`.
- A request again with the same key, method, path and body gets the stored
  response again. The fill does not run again.
- A request with the same key and another body gets 422 with the problem type
  `idempotency-key-reused`.
- A request with the same key while the first request runs gets 409 with the
  problem type `idempotency-key-in-progress`.

The keys of each tenant and each caller are separate. Thus the same key from
another caller, or in another tenant, is a new request.

The header `Idempotency-Kept: 1` is for HTTP only. A command over gRPC gets no
such metadata (ST-SUP-Q199 (d)). After a failure, a gRPC client sends the
command again only with the same key: the service then gives the stored
answer, or runs the command once.

The runtime keeps only an answer that commits. It does not keep an error
answer: a 404, a 400, a declared refusal, an answer of 5xx, an answer of
429, or an answer 409 with the code `conflict`. For each of these, it rolls
back the transaction of the command, and the key with it. A request again
with the same key then runs the fill again, and can get another answer. The
rows that the fill writes and the effects that it stages in the
outbox are in that transaction, so only the run that commits keeps them.
One answer is not an error in this sense: a before slot of a collection that
halts the command (its result sets `Halt` with a status). The command then
commits with no write, and the runtime keeps the answer of the halt with the
key, also when its status is a 4xx. A request again with the same key gets
that stored answer, and the slot does not run again. But a halt with a status
of 500 or more, or 429, is not kept: the command rolls back as for an error
answer, and a request again with the same key runs the slot again. A before
slot that refuses the request (its result is not `Ok`) rolls back as an error
does.
Anything that the fill does outside the transaction, such as a log line,
occurs again at each request. It can also occur twice in one request: the
runtime runs a command again once, in a new transaction, when the database
refuses a prepared statement that a change of a table made stale
(ST-SUP-RP04-LC11). Thus, send each change to another system as an
effect through the outbox (see [Effects](#effects)), never from the fill
directly. A worker then sends it after the commit.

A worker can send one effect more than one time, for example after a crash
before it records that the send is done (see [The fill of a
worker](#the-fill-of-a-worker)). Thus the system that gets the effect must
find a second copy and ignore it: give the effect a stable ID in its
payload, such as the ID of the row and the change, and let the receiver keep
the IDs that it applied.

The runtime keeps each key for the time in `idempotency.retention`. The
default is `24h`.

To send the same answer again, the runtime keeps the whole answer of each
key: its status, its headers and its body. The body holds the fields of the
row, also a `pii` field, such as an email. From runtime v0.138.0, a service
with a `pii` or a `secret` field seals the headers and the body of each
stored answer with its key ring, with the tenant, the principal and the key
as the place of the sealed value (ST-SUP-Q182 (b)). A replay opens them and
gives back the first answer byte for byte. Such a service needs its key ring
(see [Rotate and back up the key ring of the secret
fields](operations.md#rotate-and-back-up-the-key-ring-of-the-secret-fields)).
A service with no `pii` and no `secret` field keeps its answers in clear for
the retention of the key, 24 hours by default: such an answer holds no
personal data. Do not make the retention longer than your clients need.

A key row that a release before v0.138.0 stored in clear does not match a
retry of a release that seals, and a sealed row does not match a retry of a
release before: the retry gets `idempotency-key-reused`, and the client sends
it again with a new key. The runtime never answers the sealed bytes as a
body.

A delete of a row closes the answers that can hold it. When a command or a
worker deletes a row of an entity with a `pii` field, or an update empties
such a field, the runtime replaces each stored answer that can hold the value
with status 410 and the problem type `idempotency-answer-erased`, in the
same transaction. A retry with the key of that answer gets the 410: the first
request ran, and its answer is no longer kept. It gives no value back and
makes no new row. The same key with another request is still
`idempotency-key-reused`.

- A command that answers with an empty body, or with `{}`, keeps its answer.
  Give a command that deletes a row an empty answer, so that a retry of it
  gets the same answer.
- A command that deletes a row with a `pii` field and answers with content
  gives that answer once. A retry of it gets the 410.
- A create, an update or a patch of a collection keeps its own answer, also
  when it empties a `pii` field, because that answer is the row after the
  write. So a client that clears a phone number and loses the connection gets
  the 200 on its retry. A command that empties such a field and answers with
  content gives that answer once, because the content can hold the old value.
- A command that read a row with no lock, and whose row another command
  changed or deleted before the end, also gives its answer once. So a 410 does
  not always mean that the row is gone: the row was deleted **or changed**.
- An answer that an entity with a `pii` field is not in does not change.

See [What a delete leaves](operations.md#what-a-delete-leaves) for the other
copies of a deleted row.

### Refusals

A refusal is an answer that the fill gives when a business rule stops the
command. Each refusal has:

- `name`, in lower snake case.
- `status`: 400, 403, 404, 409, 412 or 422.
- `code`: a fixed code, such as `stock.short`. The codes `internal` and
  `conflict` are reserved.

The contract has one value for each refusal, named with the command and the
refusal: `commands.PlaceOrderShortStock` and `commands.PlaceOrderNotDraft`.
The fill returns this value as its error. The handler then answers with the
status and the code of the refusal. From runtime v0.139.0, the error
`command.ErrNotFound`, which a read of the handle gives for a row that is not
there or that the caller may not read, is 404 with the code `not_found`, and
`NotFound` over gRPC. Any other error is 500 with the code `internal`, and the
transaction is rolled back. The log then has one line `command.fill.failed`
with the command and a fixed cause class, and no error text. To tell the
client which ID is wrong, map `command.ErrNotFound` to a declared refusal, as
[the developer reference of fills](fills.md#map-an-error-of-the-handle-to-a-refusal)
shows.

### The answers of a command over gRPC

A command over gRPC gives each answer that is not a success as a gRPC
status. The message of the status is the fixed code or the problem type
alone (walkthrough 28, GRPC-CODES). The server checks the token before the
command, so the two answers with no verified identity have a message of
their own (walkthrough 29, GRPC-UNAUTH):

| Answer | HTTP | gRPC status | Message |
|---|---|---|---|
| No `authorization` metadata, more than one `authorization` value, a value of more than 16400 bytes, or a value that is not one `Bearer` token | 401 | `Unauthenticated` | `authentication is required` |
| A token that the service cannot verify | 401 | `Unauthenticated` | `invalid access token` |
| A verifier that gives `PermissionDenied`, `Internal` or `Unavailable`, such as when the identity provider or its keys cannot be reached | none | the status of the verifier, such as `Unavailable` | the message of the verifier |
| No idempotency key, where the command requires one | 400 | `InvalidArgument` | `idempotency-key-missing` |
| A key that is not one structured string of 1 to 255 characters | 400 | `InvalidArgument` | `idempotency-key-invalid` |
| The same key with another request | 422 | `FailedPrecondition` | `idempotency-key-reused` |
| The same key while the first request runs | 409 | `Aborted` | `idempotency-key-in-progress` |
| The same request again, after a delete closed its answer | 410 | `FailedPrecondition` | `idempotency-answer-erased` |
| A message that cannot be read | 400 | `InvalidArgument` | `bad_request` |
| An `authz-revocation-after` value that is not a revocation, or more than one `authz-revocation-after` value | 400 | `InvalidArgument` | `bad_request` |
| A call that its client cancelled, or whose deadline passed, during the wait for a revocation | none | `Canceled` or `DeadlineExceeded`, the status of the context | the text of the context error |
| A value that the checks of the command refuse | 400 | `InvalidArgument`, with a `google.rpc.BadRequest` detail that names the field | `invalid` |
| A change that its audit record cannot hold (see [How large a value can be](#how-large-a-value-can-be)) | 413 | `InvalidArgument`, with a `google.rpc.BadRequest` detail that names the largest field and the limit | `too_large` |
| The caller does not have the permission on the row, or the row is not there | 404 | `NotFound` | `denied` |
| The fill returns `command.ErrNotFound` | 404 | `NotFound` | `not_found` |
| A declared refusal of status 400 or 422 | 400, 422 | `InvalidArgument` | the code of the refusal |
| A declared refusal of status 403 | 403 | `PermissionDenied` | the code of the refusal |
| A declared refusal of status 404 | 404 | `NotFound` | the code of the refusal |
| A declared refusal of status 409, or a write conflict | 409 | `Aborted` | the code of the refusal, or `conflict` |
| A delete of a row that other rows refer to | 409 | `FailedPrecondition` | `reference.in_use` |
| A declared refusal of status 412 | 412 | `FailedPrecondition` | the code of the refusal |
| A request that names no version of the row that the command changes | 428 | `InvalidArgument` | `row.version_required` |
| A request that names another version of the row than it has now | 412 | `Aborted` | `row.version_changed` |
| A decision that the authorization provider cannot make now, a database that cannot serve now, or a statement that ran past its statement timeout (SQLSTATE 57014) while the caller still waits | 503 | `Unavailable` | `undecided` or `unavailable` |
| Any other error | 500 | `Internal` | `internal` |

Thus a client that must tell a reused key from a declared refusal of
status 412 reads the message, not only the status code.

### Effects

An effect is a message that the fill stages in the outbox, in the transaction
of the command. A worker that consumes the destination gets the message after
the commit. The fill stages it with `h.Effects().Stage`:

```go
err := h.Effects().Stage(ctx, "fulfillment", "fulfill", updated, payload)
```

The arguments are the destination, the effect name, the loaded row that the
message is about, and the payload as JSON.

### A relationship that a command writes

The command `grant-clerk` makes a user a clerk of a warehouse:

<!-- excerpt -->
```yaml
  - name: grant-clerk
    writes: [Warehouse]
    resource_type: warehouse
    permission: manage
    resource_member: warehouse_id
    fill: grant-clerk
    route: POST /warehouses/{warehouse_id}/clerks
    relationships_written: [warehouse#clerk]
```

Each relation in `relationships_written` is a relation of the SpiceDB type of
an entity that the command writes. A command cannot write the relation
`tenant`, a relation `worker_<name>`, or a relation that the runtime writes
itself.

For each relation, the contract has two helpers:
`commands.GrantClerkRelateClerk` and `commands.GrantClerkUnrelateClerk`. Each
takes a loaded row of the handle, the subject type and the subject ID. The
runtime writes the tuple to SpiceDB after the commit.

The runtime forms the SpiceDB ID of a user as the base64url form of the
issuer, a `|`, and the base64url form of the `sub` claim. The contract has no
helper that makes this ID for another user. The fill of the example makes it
from the issuer part of the caller's own ID.

### The fill of a command

The fill package exports `New`, which gives the fill function of the command
type `commands.<Command>Fill`. This is a part of the fill of `place-order`:

```go
// New gives the fill of place-order.
func New() commands.PlaceOrderFill {
	return func(ctx context.Context, req *commands.PlaceOrderRequest, h *commands.PlaceOrderHandle) (*commands.PlaceOrderResponse, error) {
		orders, err := commands.OrderRepository(h)
		if err != nil {
			return nil, err
		}
		order, err := orders.GetForUpdate(ctx, req.OrderId)
		if err != nil {
			return nil, err
		}
		if order.Value().Status != "draft" {
			return nil, commands.PlaceOrderNotDraft
		}
		// Reserve the stock, update the order and stage the effect.
	}
}
```

The handle gives a repository for each entity in `writes`, such as
`commands.OrderRepository(h)`, and a read-only repository for each entity in
`reads`. It gives no database, no network client and no other entity. [The
developer reference of fills](fills.md) gives each method of a repository and
the decision that it makes.

### An entity that a command only reads

`place-order` reads the warehouse of its order and does not change it, so it
names `Warehouse` in `reads` and not in `writes` (decision ST-SUP-Q257). The
contract gives the fill `commands.WarehouseReader(h)`, a `command.Reader` with
only `Get` and `List`, and values `commands.WarehouseView` with no secret
field:

```go
warehouses, err := commands.WarehouseReader(h)
if err != nil {
	return nil, err
}
warehouse, err := warehouses.Get(ctx, order.Value().WarehouseID)
if err != nil {
	return nil, err
}
```

- The runtime decides each row with the read permission of the entity, and a
  list with its list permission, as the caller, as a query does. It does not
  decide the permission of the command on these rows. A row that the caller
  may not read is not found.
- The reader has no create, update, delete, locked read or locked list, and
  its value has no secret field, so a fill cannot change the entity or reveal
  a secret of it. A fill that calls a write on it does not compile.
  `commands.WarehouseRepository` exists only when another command writes
  `Warehouse`, and the runtime refuses it for `place-order` before any
  statement.
- A declared list of the command may name an entity of `reads`, with no
  `lock`. Its function gives `commands.WarehouseView` rows. A list of a child
  entity in `reads` decides the read permission of the parent entity on the
  parent row, as the caller, not the permission of the reference.
- A `Get` of a child entity, which has no resource type of its own, decides
  the read permission of each parent entity with a resource type on the row
  that the child refers to, as the caller, whether the command reads or
  writes the child (from runtime v0.236.0). A child row whose parent the
  caller may not read is not found, and a missing child row takes the same
  decision. A parent whose read is `public` takes no decision. A locked read
  of a child decides on its loaded parent rows as before, not the read
  permission.
- A child with two parents that have a resource type, such as a line under
  an order and a catalog item, needs the read of both: a user who can read
  only the order does not see the line.
- `stego apply` refuses a command that writes or reads a child of an entity
  with a resource type and no `permissions.read`: declare the read, or
  `public`. It also refuses a command that writes or reads a child of a
  child, an entity with no resource type whose references reach a resource
  type only through another child: give it a reference to the entity with
  the resource type, or a resource type of its own (security review sec-105).
- The fill cannot stage an effect for a value of an entity in `reads`:
  `Stage` refuses it. Stage the effect for a row that the command writes.
- A loaded value of the reader can be the parent of a create, such as a new
  row under the warehouse.
- An entity that a command only reads does not make the command a guard of a
  reset of attempts of that entity (ST-DECL-INV104).
- Move an entity from `writes` to `reads` when the command does not change
  it. The fill then calls `<Entity>Reader` in place of `<Entity>Repository`
  and the `<Entity>View` type in place of `<Entity>`, and you sign it again.

### The lists of a command

A command fill reads a set of rows through a declared list, as a worker fill
does (ST-DECL-INV94). `place-order` reads the stock items of the warehouse of
its order. The warehouse comes from the order, so the term gives a parameter
in place of a value:

<!-- excerpt -->
```yaml
    lists:
      - name: stock-of-warehouse
        entity: StockItem
        filter:
          - {field: warehouse_id, op: equals, param: warehouse_id}
```

`stego apply` writes the list `commands.PlaceOrderStockOfWarehouse` in
`out/commands`. Because the list has a parameter, it also writes the function
`commands.PlaceOrderStockOfWarehouseWith(warehouseID string)`. The fill gives
the value of the parameter to this function:

```go
items, err := commands.StockItemRepository(h)
if err != nil {
	return nil, err
}
stock, err := items.List(ctx, commands.PlaceOrderStockOfWarehouseWith(order.Value().WarehouseID), 100)
```

The generator builds the statements of the list from the entity of the
release. When a schema change adds or retypes a field, the next release
writes the list again with the new columns. The handle binds each parameter as
a SQL parameter, never as text. A parameter of a reference field is a key: a
value that the key check of the entity refuses gives an empty list. A command
on the service-level resource has no list.

A list of a child entity reads only the rows of one decided parent. Its parent
term is `{field: order_id, op: equals, parent: true}`, and its function takes the
loaded parent row, such as `OfOrderWith(order LoadedOrder)`. The handle takes
only a row that this handle read. Before it reads a row, it decides the
permission of the reference on the parent, so a caller that may act on one
order never lists the rows of another order.

## Declare a child entity

A child entity has no resource type of its own and a reference to an entity
with one, such as a line under an order. Its rows have no permissions of their
own: the runtime decides each read and each write of a row on the row that it
refers to, its parent. Use a child entity for rows that a user never shares
apart from their parent. Give an entity a resource type of its own when a
collection, a query or a worker serves it.

`OrderLine` is a child of `Order`:

<!-- excerpt -->
```yaml
  - name: OrderLine
    references:
      order_id: {permission: edit}
    fields:
      - { name: order_id, type: ref, to: Order }
      - { name: sku, type: string, min_length: 3, max_length: 40 }
      - { name: quantity, type: int32, min: 1, max: 1000000 }
```

The command `add-order-line` writes it, and reads the order to give its row as
the parent:

<!-- excerpt -->
```yaml
  - name: add-order-line
    writes: [OrderLine]
    reads: [Order]
    resource_type: order
    permission: edit
    resource_member: order_id
    fill: add-order-line
    route: POST /orders/{order_id}/lines
    lists:
      - name: lines-of-order
        entity: OrderLine
        filter:
          - {field: order_id, op: equals, parent: true}
```

The fill gives the loaded order to the create and to the list:

```go
orders, err := commands.OrderReader(h)
if err != nil {
	return nil, err
}
order, err := orders.Get(ctx, request.OrderId)
if err != nil {
	return nil, err
}
lines, err := commands.OrderLineRepository(h)
if err != nil {
	return nil, err
}
line, err := lines.Create(ctx, commands.OrderLine{OrderID: order.ID(), Sku: request.Sku, Quantity: request.Quantity}, order)
if err != nil {
	return nil, err
}
stored, err := lines.List(ctx, commands.AddOrderLineLinesOfOrderWith(order), 100)
```

The rules of the declaration, which `stego validate` checks:

- Each reference to an entity with a resource type names its `permission` in
  `references`, and no `relation`: the runtime writes no relation for a row
  with no resource type. A create, a locked read, an update, a delete and a
  list of the rows decide this permission on the parent.
- At least one of these references is required. A row that sets none of them
  would have no parent to decide on.
- A child entity has no `resource_type`, `permissions`, `relationships` or
  `context_fields`.
- A command that writes a child entity names the entity of each required
  reference to a parent in its `writes` or its `reads`, because the fill gives
  the loaded parent to each write and each locked read.
- Only a command writes or reads a child entity. A collection, a query and a
  worker that names one is refused, because none of them decides each row on
  its parent. A collection with a create, an update, a patch or an upsert is
  also refused when its entity refers to a child entity: the request would
  name a row that nothing decides.

The repository of a child entity takes the parent in each locked read and each
write; see [The repository of an entity](fills.md#the-repository-of-an-entity).
A read with no lock decides the read permission of the parent; see
[An entity that a command only reads](#an-entity-that-a-command-only-reads).

## Declare a query

<!-- excerpt -->
```yaml
queries:
  - name: open-orders
    reads: [Order]
    resource_type: order
    permission: view
    fill: open-orders
    route: GET /open-orders
  - name: order-summary
    reads: [Order]
    resource_type: order
    permission: view
    resource_member: orderId
    fill: order-summary
    route: GET /orders/{orderId}/summary
```

| Key | What it is |
|---|---|
| `name` | The name, in lower case with hyphens. |
| `reads` | The entities that the fill can read. |
| `resource_type` | The SpiceDB type of the rows that the query reads. One entity in `reads` has this type. |
| `permission` | The permission that the caller must have on each row. |
| `resource_member` | For a get query only: the request member that holds the ID of the one row. |
| `route` | `GET` and a path under `base_path`. |
| `fill` | The name of the one fill. |
| `refusals` | The refusals that the fill can return, as for a command. Optional. |
| `rate_limit` | The limit of its route, in place of that of the service. See [Limit requests](#limit-requests). Optional. |

### A get query and a list query

A query with a `resource_member` is a **get query**. It reads one row. A query
with no `resource_member` is a **list query**. It reads one page of rows.

For a get query:

- The resource member is in lower camel case, such as `orderId`. A name with
  an underscore, such as `order_id`, is refused: `the query order-summary
  names the resource member "order_id", which is not a member name in lower
  camel case`.
- The only path parameter that the route can have is the resource member. If
  the route has no parameter, the request gives the ID in the URL query, such
  as `?orderId=...`.
- The runtime decides the permission on the row before the fill runs.

For a list query:

- The route has no path parameter. A path parameter is refused: `the query
  open-orders has the path parameter {warehouseId}, which is not its resource
  member`. Thus a list query cannot take the ID of a parent from the path. The
  request of a list query holds only the cursor and the page size, so the fill
  filters the rows only by values that the fill itself sets.
- The runtime keeps only the rows on which the caller has the permission.
- The request pages with `limit` and `cursor`. See [Paging](#paging).

A list query whose `method` is a gRPC server stream, such as `rpc
ListAccounts(ListAccountsRequest) returns (stream Account)`, is a **stream
query**. It is served over gRPC only: the stream sends each row that the
caller may read, and has no page. A stream query declares no `route`.
Checking refuses a route on it: `query "list-accounts" has the route "GET
/accounts" and the gRPC method billing.v1.Billing/ListAccounts, which is a
server stream; a stream is served over gRPC only, so remove the route`. To
list the same rows over HTTP, declare a second list query with a `route` and
a unary method, or with no method. The Product owner decided that an HTTP
stream waits until an HTTP client needs one (ST-SUP-RC33-OC08). A route that
no handler serves would answer 404 or 405 with no fault, so checking refuses
it.

### The fill of a query

The fill package exports a function with the name `Fill` of the type
`queries.<Query>Fill`. It does not export `New`. This is the fill of
`open-orders`, with no change:

```go
// Fill lists one page of the placed orders.
func Fill(ctx context.Context, req queries.OpenOrdersRequest, h *queries.OpenOrdersHandle) (queries.OpenOrdersResponse, error) {
	orders, err := queries.OpenOrdersOrders(h)
	if err != nil {
		return queries.OpenOrdersResponse{}, err
	}
	page, err := orders.List(ctx, queries.ListRequest{Limit: req.Limit, After: req.After,
		Where: []query.Equal{{Field: "status", Value: "placed"}}})
	if err != nil {
		return queries.OpenOrdersResponse{}, err
	}
	items := make([]Item, 0, len(page.Items))
	for _, o := range page.Items {
		v := o.Value()
		items = append(items, Item{ID: o.ID(), WarehouseID: v.WarehouseID, TotalUnits: v.TotalUnits})
	}
	return queries.OpenOrdersResponse{Items: items, Next: page.Next}, nil
}
```

`query` is the package `github.com/910-software-solutions/stego/registry/runtime/query`, and
`Item` is a type of the fill. The handler writes `Items` as JSON.

The request of a get query has one field for the member: `req.OrderID` for
`orderId`. The response of a get query is any value that the handler can
write as JSON.

Do not put a secret in the answer of a query. The read-only value of an
entity has no `secret` field, so a query fill cannot read a stored secret.
The OpenAPI document gives a query answer as any JSON value, with no
`x-sensitive` mark, and the generated CLI writes it to stdout. A call that
makes a secret, such as a new API key, is a command with a `debug_redact`
member in its response message (see [A secret member](#a-secret-member);
ST-SUP-Q199 (a)).

### An optional field in a command and in a query

The Go type of an optional field is not the same in the two packages:

- In `out/commands`, an optional field that is not bytes or jsonb is a
  pointer, such as `*string`. A command writes the row, so `nil` sets the
  column to NULL, and a pointer to `""` sets it to the empty text.
- In `out/queries`, the value that a fill reads has the field as a value,
  such as `string`. A NULL column gives the zero value: `""`, `0` or `false`.

Thus a command fill uses `v.Carrier != nil` and `*v.Carrier`, and a query
fill uses `v.Carrier` with no `*`. Do not copy the code that reads a field from
a command fill into a query fill.

The rest-api handlers read the type `<Entity>View`, in which an optional field
is a pointer, so an answer leaves out a NULL field (decision ST-SUP-Q128,
option B). The value that a query fill reads did not change, so no fill had to
change. Thus a query fill cannot tell NULL from the zero value. A pointer in
the query value needs a major version of each archetype that has a query
(ST-SUP-Q128, option A), and it is not built.

## Paging

A collection list and a list query page in different ways:

| | Collection list | List query |
|---|---|---|
| Page size parameter | `pageSize` | `limit` |
| Default page size | 100 | 100 |
| Largest page size | 1000. A larger value gives 1000. | 1000. A larger value gives 400. |
| Value less than 1 | 400 | 400 |
| Next page | `cursor` | `cursor` |
| Response | `items` and `next` | `items` and `next` |

Each parameter name is exact. A collection list reads only `pageSize`,
`cursor`, `orderBy`, `fields` and `search`. It answers 400 for each other
parameter, such as `limit` or `PageSize`, and the detail names the parameter
(rest-api 4.14.0). A list query ignores `pageSize`. Give the `next` value of a response as the `cursor`
of the next request. A cursor is valid only for the same list, tenant and
caller. Another cursor gives 400.

A list compares text in the code-point order: the C collation of
PostgreSQL, which compares the bytes of the UTF-8 text. This holds for
`search`, for `orderBy` and for the position of a cursor, whatever the
locale of the database. Thus `B` comes before `a`, and `a` before `é`. The
search indexes of the table are in the C collation, so a search and an
order use them (decided by the owner, John, 2026-12-17, ST-SUP-Q305).
Before, a list compared text in the collation of the database, such as
`en_US.utf8`; a compare of long text in such a collation can take seconds.
A query fill that orders text with its own SQL gets the collation that it
writes.

## Commands that take files

A command with `files` takes many small files with its request, in one
transaction, such as 1,000 short sounds. A fill can also make a file with
`h.NewFile`. See [Commands and workers](files.md#commands-and-workers) in the
guide of the files.

## Commands and queries in the OpenAPI document

From rest-api 4.17.0, the OpenAPI document of the service
(`out/internal/api/openapi.json`, also served at its discovery route) holds
each command and each get or list query that the service serves over HTTP, at
its route. Its operationId is the name in lower camel case, such as
`dischargePatient`. A command has its path parameters, the required header
`Idempotency-Key`, the request and the response message in their protobuf
JSON form, and a response for each refusal. A list query has `cursor` and
`limit`. A stream query is served over gRPC only, so it is not in the
document.

The protobuf JSON form names each member in lower camel case, such as
`closedRecords`, and gives a 64-bit integer as a string. A request can give a
member by either name, such as `insurance_number` or `insuranceNumber`. Thus
the request validation of the document does not check the body of a command;
the command runtime decodes it.

A service with both commands and collections, such as a rest-crud service,
answers in two forms. A client must read each answer in its own form:

| | A command route | A collection route (rest-api) |
| --- | --- | --- |
| Member names | Lower camel case, such as `walletId` | The declared field name, in lower snake case, such as `wallet_id` |
| A 64-bit integer (`int64`) | A JSON string, such as `"balance": "120"` | A JSON number, such as `"balance": 120` |
| A member with the zero value, such as 0 or `""` | Not in the answer, as the protobuf JSON form gives it | In the answer, for a required field |
| The status of a success | 201 when the last segment of the path is a plain word, else 200 (see [The route and the resource member](#the-route-and-the-resource-member)) | 201 for a create (`POST` to the collection), 200 for a read, a list and an update, and 204 for a delete |

Thus a client of its own, such as a script with `curl` and `jq`, reads
`.walletId // ""` and converts the string of a 64-bit integer in a command
answer, and reads `.wallet_id` and a number in a collection answer.

A service with no rest-api component, such as an rpc-service, has no such
document; the command component writes the document of its command and query
routes, in the same form, in `out/commands/openapi.json`.

The generated clients come from this document. Bind the mixin `go-sdk` for a
Go client (`out/sdk`) and the mixin `cli-application` for a CLI
(`out/cli/cmd`), with `mixins: [go-sdk, cli-application]`. See the READMEs of [go-sdk](../registry/components/go-sdk/README.md) and
[cli-application](../registry/components/cli-application/README.md).

## Limit requests

A service counts the requests of each caller and of each tenant, so that one
program with a fault, or one busy tenant, cannot take the service from the
others. `stego init` writes the limits into a new `service.yaml`:

<!-- excerpt -->
```yaml
rate_limits:
  mode: enforce                        # enforce, report or none
  caller: {rate: 20/s, burst: 200}     # one person or one program
  tenant: {rate: 200/s, burst: 1000}   # all callers of one tenant together
```

`burst` requests can come at one time, and then as many as `rate` gives. A
`rate` is a whole number from 1 to 100,000 for each second, minute or hour,
such as `20/s`, `60/m` or `10/h`. With no `burst`, the burst is the number of
the rate. The rate must fill the burst in at most one hour. A service with
`tenancy: {kind: single}` has no limit of a tenant.

The `mode` is one of these:

| Mode | A request over a limit |
|---|---|
| `enforce` | gets the answer 429 |
| `report` | is served, and counted. This is the mode of a service that states none, and `stego validate` warns of it |
| `none` | is not counted. Give a `reason` in place of the numbers |

Give a route its own limit where the default does not fit it, such as a route
that sends mail or calls a model that you pay for. A collection has a limit for
each operation, and `default` for the operations that it does not name:

<!-- excerpt -->
```yaml
  warehouse-orders:
    entity: Order
    scope: { warehouse_id: Warehouse }
    operations: [create, read, list]
    rate_limits:
      default: {caller: {rate: 10/s, burst: 50}}   # each operation of the collection
      create: {caller: {rate: 60/m, burst: 20}}    # this operation
```

A command and a query have one:

<!-- excerpt -->
```yaml
  - name: grant-clerk
    writes: [Warehouse]
    resource_type: warehouse
    permission: manage
    resource_member: warehouse_id
    fill: grant-clerk
    route: POST /warehouses/{warehouse_id}/clerks
    relationships_written: [warehouse#clerk]
    rate_limit: {caller: {rate: 100/h, burst: 20}, tenant: {rate: 500/h, burst: 100}}
```

A route can have no limit, with a reason:

<!-- excerpt -->
```yaml
  - name: order-summary
    reads: [Order]
    resource_type: order
    permission: view
    resource_member: orderId
    fill: order-summary
    route: GET /orders/{orderId}/summary
    rate_limit: {unlimited: true, reason: the displays of a warehouse read it each second}
```

The nearest limit wins: the
operation, then the `default` of the collection, then the service. The caller
and the tenant resolve apart, so a route that states only `caller` still takes
from the tenant limit of the service. A route with a number of its own has a
count of its own, and does not take from the limit of the service. So the
limits of many routes add up, also when each one is low. To lower what one
caller can send in all, lower the number of the service.

### The answer over a limit

| | HTTP | gRPC |
|---|---|---|
| Status | 429 | `RESOURCE_EXHAUSTED` |
| Code | `rate.caller_limited` or `rate.tenant_limited`, in the problem body | the same, as the message |
| When to try again | `Retry-After`, in whole seconds | `google.rpc.RetryInfo` |

The service refuses the request before it reads the `Idempotency-Key` and
before it does any work. So send the same request again, with the same key,
after that time. The answer says that this request did nothing. It says nothing
of an earlier request with the same key whose answer was lost.

One more answer has this form, in each mode: 429 with the code
`rate.search_limited`, on the list of an entity with
`expected_cardinality: small` and on a query that reads one. On each replica,
one person runs at most three lists of such an entity at a time, and one long
list of all entities together. The next one waits. It gets this answer when the
wait took 5 seconds. Long is a list for which the authorization provider finds
more than 1000 rows of the person, in all tenants together.

A service account is one person here. So a program that lists one entity with one
account gets through about three lists for each answer time of the authorization
provider, on each replica. In a measurement with an answer time of about 10 ms
and 32 requests at a time, that was about 250 short lists a second. More
replicas of the service let more lists through.

Each generated client knows the answer:

- The CLI waits for a `Retry-After` of at most 5 seconds and sends the request
  one more time. Else it ends and says when to try again.
- The Go SDK gives `RateLimited(status, header, body)`, which tells the answer
  and the time.
- The TypeScript SDK gives `SDKError` with `status` 429, `apiCode` and
  `retryAfter`.
- The browser backend passes the answer to the browser.

### What the limits count

- A caller is a person, by their account: two sign-ins of one person have one
  limit. A sign-in with no account, such as a program with a token of its own,
  is a caller too, by the issuer and the subject of its token. An address never
  counts.
- The service counts the sign-in first, before it reads the account, so a
  refused caller costs no query.
- Each request after the sign-in check counts one: a request to a path that
  no route has, and a stream or a request with `Prefer: wait`, however long
  it lasts. The health routes and the API document do not count, and neither
  do workers, consumers and the relay.
- Each pod counts for itself, in memory. With 3 pods, a caller can get up to 3
  times the number, and a restart begins again. So a limit is no quota for a
  bill.

While another tenant is active, one tenant also holds at most three quarters of
the database connections of a pod, in each mode. Its other requests wait in a
line of its own, at most 5 seconds, and then get 503 with `Retry-After: 1`. A
tenant that is alone uses all of them. See [the connections of one
tenant](delivery.md#the-connections-of-one-tenant).

The gRPC server of a pod handles 128 calls and 32 streams at one time. A tenant
that is alone uses all 128 calls and 28 streams. While another tenant is
active, one tenant holds at most 96 calls and 24 streams, and more busy tenants
hold about equal parts. A call of a tenant that holds few waits at most 2
seconds for a place. Each other call or stream with no place gets
`RESOURCE_EXHAUSTED` at once.

A stream can stay open for minutes, so the pod keeps 4 streams free for the
next tenant. `STEGO_GRPC_STREAMS_KEPT` changes the 4, from 0 to 8. With 0, one
tenant can use all 32, and the next one can wait until a stream ends. An RPC
process of its own (`grpc-processes`) shares nothing among tenants.

These places are apart from the limits above: with `mode: enforce`, a tenant
that is alone still gets 429 over its rate.

Both rules protect the tenants from each other. Between the people of one
tenant, only the limit of the caller protects.

### Turn the limits on in a service that exists

A service that states nothing starts to count when it takes this release, and
refuses nobody.

1. Look at the counter `request.limited` for a week of normal work, imports
   and night jobs too. Its fields are the route, the limit (`caller` or
   `tenant`) and the outcome. The event `request.over_limit` names the tenant
   and the opaque ID of the caller.
2. Give a higher number to each caller and tenant that needs it, in
   `STEGO_RATE_LIMITS` of the deployment.
3. Write `mode: enforce`. To try it in one environment first, set
   `STEGO_RATE_LIMITS={"mode":"enforce"}` there.

To change a number of one deployment, or to stop the refusals in an incident,
see [the rate limits of a deployment](operations.md#change-the-rate-limits-of-a-deployment).
`stego compat` warns of a change that can refuse a request which the version
before served.

### What belongs at the edge

The limits stand after the sign-in check, so they do not do the work of the
load balancer, the gateway or the CDN in front of the service:

- They do not stop a network flood. When packets, connections or TLS
  handshakes fill the machine, the request never gets to the service.
- They do not limit by address, and they do not stop a flood of bad tokens.
  The service refuses a bad token with no database call, so the flood stays
  cheap, but only the edge sees the true address of the client.
- They do not limit the guesses of a password. The sign-in provider does.
- A person with a hundred accounts has a hundred limits.

## Declare a worker

<!-- excerpt -->
```yaml
workers:
  - name: fulfill-orders
    trigger: consumes fulfillment
    writes: [Order, StockItem]
    resource_type: order
    permission: fulfill
    fill: fulfill-orders
  - name: low-stock-scan
    trigger: every 1m
    writes: [StockItem]
    resource_type: stock_item
    permission: scan
    fill: low-stock-scan
    lists:
      - name: low-items
        entity: StockItem
        filter:
          - {field: quantity, op: less_than, value: 10}
```

| Key | What it is |
|---|---|
| `name` | The name, in lower case with hyphens. |
| `id` | The first name, when you give the worker a new name. Its waiting messages, its lease and its permissions go by it. See [Give a field or an entity a new name](schema-changes.md#give-a-field-or-an-entity-a-new-name). Optional. |
| `trigger` | `every <interval>`, in whole seconds, minutes or hours (`s`, `m`, `h`) from `10s` to `24h`, or `consumes <destination>`. |
| `writes` | The entities that the fill can read and write. |
| `resource_type` | A SpiceDB type of the rows that the worker reads and writes. |
| `permission` | The permission that the worker needs on each row that it reads or writes. |
| `fill` | The name of the one fill. |
| `effects` | The messages that the fill can stage, as for a command. Optional. |
| `single` | For an `every` worker: when true, one instance of the service runs the worker at a time, under a lease. The default is true. |
| `lease_ttl` | The time that the lease holds, from `15s` to `5m`. The default is `15s`. |
| `lists` | The lists of rows that the fill reads. See [The lists of a worker](#the-lists-of-a-worker). Optional. |

The component `worker` is at the stage alpha. Accept it in the declaration
with a date before its sunset (2027-04-30) and a reason:

<!-- excerpt -->
```yaml
experimental_acceptances:
  - {component: worker, accepted_until: 2027-03-31, reason: the fulfillment worker reacts to placed orders}
```

### The two triggers

- `every 1m`: the runtime runs the fill once in each tenant at each tick, in
  one transaction of that tenant. The ticks are at the multiples of the
  interval since the Unix epoch, in UTC: `every 1h` runs at the start of
  each hour, and `every 24h` at 00:00 UTC. The first tick is the first such
  time after the worker starts, not the start: an `every 24h` worker that
  starts at 10:00 UTC runs first at 00:00 UTC the next day. A tick that is
  due while the service is stopped, or while a tick of the worker runs, is
  not run later.
- `consumes fulfillment`: the runtime runs the fill once for each message of
  the destination `fulfillment`, in the transaction of the tenant of the
  message. A command or a worker stages these messages as an effect.

### A job that runs once a month

The longest interval of `every` is `24h`. A worker has no calendar trigger,
such as "on the first day of each month". For a job of each month, run the
worker each hour, and let the fill find out if the month has a run already:

1. Declare the worker with `trigger: every 1h`.
2. Declare an entity that records each run, with the period as a field, such
   as `MonthlyClose` with `period` (`pattern: "^[0-9]{4}-[0-9]{2}$"`). Put it
   in `writes`.
3. Declare in the worker a list of the runs of one period: the list
   `closes-of-period` of the entity `MonthlyClose`, with the filter term
   `{field: period, op: equals, param: period}`.

4. In the fill, find the period from the tick, which is the time of the run.
   Return with no change when the list holds a row of the period. Else do the
   job, and create the row of the period in the same transaction:

   ```go
   first := time.Date(tick.Year(), tick.Month(), 1, 0, 0, 0, 0, time.UTC)
   period := first.AddDate(0, -1, 0).Format("2006-01") // the month before the tick
   closes, err := workers.MonthlyCloseRepository(h)
   if err != nil {
   	return err
   }
   done, err := closes.List(ctx, workers.MonthlyCloseClosesOfPeriodWith(period), 1)
   if err != nil || len(done) > 0 {
   	return err
   }
   // Close the month here, then record it.
   _, err = closes.Create(ctx, workers.MonthlyClose{Period: period})
   return err
   ```

The first run of each month closes the month before it. When the service is
stopped at the start of a month, the first run after the start does the
job. A run that fails commits nothing, so the next run does the job again.
Each run reads one list in each tenant, which costs little. Use the first day
of the month in UTC, as above, and not `tick.AddDate(0, -1, 0)`: on 31 March
that gives 3 March. A daily job is `every 24h`. A worker that must run at one
time of the day uses the same form: `every 1h` and a check of the hour.

A job of each week uses the same pattern with the ISO week as the period
(walkthrough 27, W-WEEK). There is no weekly trigger, because `every` stops
at `24h`. Declare the period as `pattern: "^[0-9]{4}-W[0-9]{2}$"`, such as
`2026-W47`, and find the week before the tick from its ISO year and week:

```go
year, week := tick.AddDate(0, 0, -7).ISOWeek() // the week before the tick
period := fmt.Sprintf("%04d-W%02d", year, week)
```

Use `ISOWeek` and not `tick.Year()`: the first days of January can be in
the last week of the year before, such as 1 January 2027 in `2026-W53`. An
ISO week starts on Monday in UTC, so the first run on Monday closes the
week before it.

### The permission of a worker

A worker acts as the service account `service_account:<worker name>`, not as
a user. Each tenant gives this account one relation on the SpiceDB type
`tenant`. The runtime writes these tuples. See
[Worker grants in each tenant](workers.md).

Do these steps in the schema for each worker:

1. Give the type `tenant` the relation `worker_<worker name in snake case>`
   of the subject type `service_account`:

   <!-- excerpt -->
   ```zed
   definition tenant {
   	relation worker_fulfill_orders: service_account
   	relation worker_low_stock_scan: service_account
   	relation worker_ship_orders: service_account
   }
   ```

   Validate refuses a schema without this relation.

2. Give each type of row that the worker reads or writes the relation
   `tenant` and the permission that the worker names, through the worker
   relation. The runtime relates each row to its tenant when it creates the
   row.

   <!-- excerpt -->
   ```zed
   	relation tenant: tenant
   	permission fulfill = tenant->worker_fulfill_orders
   ```

   The worker `fulfill-orders` writes `Order` and `StockItem`, so the types
   `order` and `stock_item` both have the permission `fulfill`.

Validate refuses a type in `writes` or `reads` that does not have the
permission. From rest-crud 3.274.0, validate and plan also give the warning
`worker-relation` for each such type, and for `resource_type`, whose
permission does not reach the worker relation (walkthrough 28, CHK-WREL).
Without that path, the worker has the permission only on a row that gives
it to `service_account:<worker name>` in another way, such as an owner
relation of a row that the worker created. The runtime refuses each read
and write of the worker on the other rows, and a consuming worker parks
each such event after its retries.

3. When the worker creates a row with no parent, give the type `tenant` the
   permission of the worker too. A row has no parent when its entity has a
   resource type and no required reference to an entity with a resource type,
   such as the local copy of an event of another service. The runtime decides
   such a create on the tenant resource with the permission of the worker. A
   consuming worker also needs the permission of the stager there.

   The SpiceDB ID of the tenant resource is tenant-qualified, as each other ID
   of a tenant is: `tenant:<base64url of the tenant ID>/<base64url of the
   tenant ID>`, with no padding. For the tenant `acme`, it is
   `tenant:YWNtZQ/YWNtZQ`. A grant on `tenant:acme` is not a grant in the
   tenant `acme`, and it gives nothing. This command gives the ID:

   ```bash
   b64() { printf %s "$1" | base64 | tr '+/' '-_' | tr -d '=\n'; }
   TENANT=acme
   t=$(b64 "$TENANT"); echo "tenant:$t/$t"
   ```

   For a worker `record-orders` with the permission `record`, the type
   `tenant` holds `relation worker_record_orders: service_account` and
   `permission record = worker_record_orders`.

   Generation refuses a schema whose type `tenant` has no such permission,
   and validate gives the warning `worker-root-create` before that.

   A person reads such a row only through a relation of the type `tenant`.
   Give the type `tenant` the relation `service` of the provisioning resource
   type, such as `relation service: service`. Then each Provision relates the
   tenant resource to the service-level resource of the same tenant, which
   holds the admins of the Provision, and each Retire deletes the relation
   (ST-SUP-RC27-OC18). The schema then decides who reads the row, such as
   `permission audit = service->admin` on the type `tenant` and
   `permission view = tenant->audit` on the type of the row. Validate refuses
   the relation `service` when the declaration has no tenant provisioning, or
   when the relation admits another subject type. See [the developer
   reference of fills](fills.md#rows-with-no-parent-and-who-reads-them).

### The fill of a worker

The fill package exports `New`, as for a command. The type of the fill
function depends on the trigger.

A consuming worker gets the message as JSON and the effect name:

```go
// New gives the fill of fulfill-orders.
func New() workers.FulfillOrdersFill {
	return func(ctx context.Context, message json.RawMessage, effect string, h *workers.FulfillOrdersHandle) error {
		var f Fulfillment
		if err := json.Unmarshal(message, &f); err != nil || effect != "fulfill" {
			return workers.Refused(ErrBadMessage)
		}
		// Read the order and the stock item, then update them.
	}
}
```

- When the fill returns nil, the transaction commits.
- When the fill returns `workers.Refused(err)`, the runtime parks the message.
  It does not deliver the message again.
- When the fill returns another error, the transaction is rolled back and the
  runtime delivers the message again. Thus a fill can get one message two
  times. Make the fill safe for this: `fulfill-orders` does nothing for an
  order that is not `placed`.

A worker writes rows through the repository of each entity in its `writes`,
as a command does. To create a row with no parent, such as the local copy of
an event of another service, give `Create` the value alone:

```go
accounts, err := workers.AccountRepository(h)
if err != nil {
	return err
}
_, err = accounts.Create(ctx, workers.Account{ProjectRef: e.ID, Plan: "free"})
```

The runtime decides that create on the tenant resource with the declared
`permission` of the worker (ST-SUP-Q164). Thus the definition of the tenant in
the schema must give that permission to the worker relation, such as
`permission bill = worker_bill_projects`. Generation refuses a schema that
does not. To create a row with a parent, give the loaded parent after the
value, such as `charges.Create(ctx, charge, account)`, where `account` is a row
that the fill read through its repository.

An interval worker gets the time of the tick:

```go
// New gives the fill of low-stock-scan.
func New() workers.LowStockScanFill {
	return func(ctx context.Context, tick time.Time, h *workers.LowStockScanHandle) error {
		// Read the stock items of this tenant and emit low_stock for each low item.
	}
}
```

### The lists of a worker

A worker fill reads a set of rows through a declared list (ST-DECL-INV94).
`low-stock-scan` reads the stock items with fewer than 10 units:

<!-- excerpt -->
```yaml
    lists:
      - name: low-items
        entity: StockItem
        filter:
          - {field: quantity, op: less_than, value: 10}
```

| Key | What it is |
|---|---|
| `name` | The name of the list, unique in its worker. |
| `entity` | An entity that the worker writes. |
| `filter` | One to eight terms. Each term has a `field` of the entity and an `op`. |
| `op` | `equals`, `not_equals`, `less_than`, `less_than_or_equals`, `greater_than`, `greater_than_or_equals` or `is_set`. |
| `value` | A constant of the field type. `is_set` takes no value. |
| `now` | `true` in place of `value`: the time of the run. This is the time of the tick of an `every` worker, and the start of the run of a consuming worker. Use it only on a timestamp field. |
| `param` | A name in lower snake case, in place of `value`: a parameter whose value the fill gives at call time, such as a field of the message. Each parameter has its own name in the list. `is_set` takes no parameter. |
| `parent` | `true` in place of `value`, with `equals`, on the reference of a child entity: the fill gives the loaded parent row, such as a `LoadedOrder`. A child entity has no resource type and a reference to an entity with one. A list of a child needs exactly one parent term, and a list of any other entity has none. Only a command has such a list: `stego validate` refuses a worker that writes or reads a child entity (see [Declare a child entity](#declare-a-child-entity)). |
| `lock` | Optional. When true, `ListForUpdate` locks the rows. The entity must declare `lock_at_most`, a whole number from 1 to 1000. |

`stego apply` writes one typed list for each declared list in `out/workers`.
When a generated file of `out/workers` is missing, `stego apply` writes it
again with no flag; it refuses a generated file that was edited by hand.
Its name is the worker name and the list name in mixed case, such as
`LowStockScanLowItems`. The generator builds the statements of the list from
the entity of the release: the columns of the entity, the tenant, and the
filter as bound values. When a schema change adds a field, the next release
writes the list again with the new column, and the release before it still
reads its own columns.

The fill reads the list through the repository of the entity:

```go
items, err := workers.StockItemRepository(h)
if err != nil {
	return err
}
low, err := items.List(ctx, workers.LowStockScanLowItems, 100)
```

A declared list takes no filter values from the fill. A list with a parameter
has a generated function `<Worker><List>With`, which takes each parameter as a
typed Go value, in the order of the terms. A consuming worker can give a field
of its message as a parameter.

A list keeps only the rows on which the worker has its permission in SpiceDB
(ST-SUP-RP10-LC17). Thus a row with no tuple is not in the list: a row that a
person or a script wrote past the service, or a new row whose tuples the relay
did not write yet. A worker that checks a rule over all the rows, such as a
sum of the balances, does not see such a row. Write the rows only through the
service. [The developer reference of fills](fills.md) gives the decision of
each method of the handle.

### A worker that creates a row from another row

A worker can handle one row two times. A consuming worker can get one
message two times, and an interval worker lists the same rows at each tick.
When the fill creates a row from another row, such as `ship-orders`, which
creates a shipment for each fulfilled order, a check in the fill alone does
not stop a second row. The list of a worker keeps only the rows whose tuples
the relay wrote (see [The lists of a worker](#the-lists-of-a-worker)). Thus a
new shipment is not in the list of the shipments of its order for a short
time, and a run in that time creates a second shipment. In a trial run, a
worker that ran again in this time made three invoices for one job.

Declare a unique key on the reference that the new row takes from the other
row. Then the database refuses the second row:

<!-- excerpt -->
```yaml
  - name: Shipment
    resource_type: shipment
    permissions: {create: ship, read: view, list: view, update: manage, delete: manage}
    references:
      order_id: {relation: order, permission: ship}
    fields:
      - { name: order_id, type: ref, to: Order, unique: true }
      - { name: units, type: int32, min: 0, max: 1000000 }
```

<!-- excerpt -->
```yaml
  - name: ship-orders
    trigger: every 1m
    writes: [Order, Shipment]
    resource_type: order
    permission: ship
    fill: ship-orders
    lists:
      - name: fulfilled-orders
        entity: Order
        filter:
          - {field: status, op: equals, value: fulfilled}
      - name: shipments-of-order
        entity: Shipment
        filter:
          - {field: order_id, op: equals, param: order_id}
```

The fill marks each order `shipped` in the transaction that creates its
shipment, so the order leaves the list of fulfilled orders when the run
commits. Without the mark, the list gives the same first 100 fulfilled orders
at each tick, and a later order never ships. The fill also keeps its check, so
a run after the relay creates no row and fails on no key:

```go
// New gives the fill of ship-orders.
func New() workers.ShipOrdersFill {
	return func(ctx context.Context, tick time.Time, h *workers.ShipOrdersHandle) error {
		orders, err := workers.OrderRepository(h)
		if err != nil {
			return err
		}
		shipments, err := workers.ShipmentRepository(h)
		if err != nil {
			return err
		}
		fulfilled, err := orders.List(ctx, workers.ShipOrdersFulfilledOrders, 100)
		if err != nil {
			return err
		}
		for _, order := range fulfilled {
			shipped, err := shipments.List(ctx, workers.ShipOrdersShipmentsOfOrderWith(order.ID()), 1)
			if err != nil {
				return err
			}
			if len(shipped) == 0 {
				shipment := workers.Shipment{OrderID: order.ID(), Units: order.Value().TotalUnits}
				if _, err := shipments.Create(ctx, shipment, order); err != nil {
					return err
				}
			}
			// The order leaves the list of fulfilled orders in the same transaction.
			v := order.Value()
			v.Status = "shipped"
			if _, err := orders.Update(ctx, order, v); err != nil {
				return err
			}
		}
		return nil
	}
}
```

Only the worker creates a shipment: the create permission and the reference
`order_id` take the permission `ship`, which the schema gives only to the
worker relation. A user who could create a shipment first would take the key,
and the worker could then not ship the order.

The mark does not stop two runs at one time, such as on two instances of a
worker with `single: false`, or a second delivery of a message to a consuming
worker. When a run creates a shipment that is already there, `Create` gives
`command.ErrConflict` and the fill returns it. The run commits nothing, and
`worker.run.failed` has the cause `conflict`. A later run, after the relay
wrote the tuples of the first shipment, finds that shipment, creates none and
marks the order.
The run record of [A job that runs once a month](#a-job-that-runs-once-a-month)
takes the same key: `unique: true` on `period`.

A key of the reference alone permits one row for each referenced row. When
an order can have one shipment for each warehouse, make the key of the
reference and the warehouse with `unique_composite`. To make a field of an
entity of the base unique, declare a unique step: see
[Unique steps](schema-changes.md#unique-steps).

### A failed run of a consuming worker

Each attempt of a consuming worker that does not commit writes one log line
`command.consumer.run_failed` at the level warn. The line gives the worker, the
destination, the event ID of the message, the attempt number, the outcome and
the cause class. It never gives the error text or a value of the message. The
attempt is also sent as `worker.run.failed` with the worker, the outcome and
the cause class.

An error of the fill that is not an error of the handle gets one of these
cause classes. The runtime reads the type of each error in the chain of the
error (`errors.As`), never its text:

| Cause | What the chain of the error holds |
|---|---|
| `fill_json` | An `encoding/json` `SyntaxError`, `UnmarshalTypeError` or `InvalidUnmarshalError`, such as from a decode of the payload. |
| `fill_parse` | A `strconv` `NumError` or a `time` `ParseError`. |
| `fill_canceled` | `context.Canceled`. |
| `fill_error` | Another error. |

The text of a fill error can hold a value of the message or of a row, so no
log line and no observation gives it. To tell an operator more, the fill logs
its own context with `log/slog`, which the fill allow list takes, before it
returns the error: names and counts, never a value. For example:

```go
	if err := json.Unmarshal(payload, &reply); err != nil {
		slog.WarnContext(ctx, "apply-partner-replies: the reply does not decode", "bytes", len(payload))
		return fmt.Errorf("decode the reply: %w", err)
	}
```

When the fill fails with the same outcome and cause class in 5 attempts in a
row, the runtime parks the message as poison (failure code `poison`) and
raises the alert of a parked message. Only the errors that the fill causes are
counted: an error of the fill (`fill_error`, `fill_json`, `fill_parse` and
`fill_canceled`, but not a fill canceled because the worker stops), a row that is not there, an invalid value, a
refused resource, a unique violation and a panic. A provider that cannot decide
now, a conflict, a failed database statement, a timeout and a lost connection
are not counted, and they start the count again. A parked message stays in the
outbox, and a person can send it again or discard it. Until a person resolves
it, a parked message holds back each later message of the same destination,
tenant and resource key, so the later events of the same row wait.

A row that a worker writes gets its relations in SpiceDB from the relay, a
moment after the run commits. Until then the worker is denied on the row, so a
list does not give it and a read is refused. Thus the run of an update event
can miss the row that the run of its create event made. When the failure of a
run comes from such a deny, the outcome is `undecided` and the cause is
`relations_pending`: the refused error of the row, also inside a declared
refusal, or a not-found error, a declared refusal or a fill error of a run
whose list left out such a row. The message goes back to pending with the
failure code `relations-pending.<n>.<time>`, the poison count does not count
it, and it does not park. A later attempt sees the row (runtime v0.186.0).
Any other failure of the run counts as before. The wait has a bound: after 10
such attempts (`command.RelationsPendingAttempts`), or 5 minutes after the
first (`command.RelationsPendingAge`), the next attempt counts as if the row
had its relations, so a row whose relations never come parks its message or
counts for poison. That attempt writes the warn line
`command.consumer.relations_pending_past_bound` with the worker, the
destination and the event ID. A run that commits does not change, so a fill that makes a
row when a list does not give it can still make a second row: declare a unique
key on the reference that it makes the row from.

The log line and the alert of a parked message are also written to standard
output as one JSON line each, also when no OpenTelemetry collector is set. The
runtime writes each log record at the level warn or higher in this way, at most
10 lines of one event name in each minute, and then one line with the event
name and the number of lines that it dropped.

### How long a message waits between two attempts

An attempt can fail because the destination is down or gives no clear answer.
The runtime then sends the message again, with the same key. After an attempt
with no clear answer, the second attempt comes at once. Each later attempt
waits: about 1 second, then twice as long each time, up to 5 minutes. A random
part is taken off, so the messages do not all come back at the same moment. An
attempt that the destination refused waits from the first time on.

After 25 attempts the runtime parks the message, which takes at least 35
minutes. Thus a short outage parks no message. A message that must land, such
as one for SpiceDB, is not parked for its attempts. A message for SpiceDB waits
at most 2 seconds, so a revocation lands soon after SpiceDB is back.

### See and resolve the parked messages

In the api mode, the service serves two routes for an operator, behind the
same authentication as the other routes:

- `GET <base path>/stego/outbox/{destination}/parked` lists the parked
  messages of the destination in the tenant of the caller: the message ID, the
  destination, the failure code, the attempt count and the times when the
  message was made and parked. It never gives the payload. It pages with the
  `limit` and `cursor` parameters, as the other lists do.
- `POST <base path>/stego/outbox/{destination}/parked/{id}:resolve` with the
  body `{"resolution": "not_acted"}` resolves one message. `not_acted` sends
  it again with the same identity, `acted` marks it done, and `discarded`
  discards it. The answer is 204, and the audit row
  `resolve-parked-message` is written in the same transaction.

Each park writes one log line `outbox.parked` at the level WARN, and adds one
to the metric `outbox.parked`. Both name the destination, the state that the
message left and the cause, one of these fixed classes (ST-SUP-RP01-LC12):

- `refused`: the destination refused the message for good.
- `not_understood`: the worker of no release could read the message within
  one hour (ST-SUP-RP01-LC40). A worker of an older release leaves such a
  message in pending for a worker of a newer release, and counts it in the
  metric `outbox.not_understood`, and writes the WARN line
  `outbox.not_understood` on its first hold, at most one line a minute for
  each destination.
- `attempts_exhausted`, `lookups_exhausted`: the attempts or the status
  lookups of the message are at their limit.
- `outcome_unknown`: the outcome of the send is not known, and the
  destination cannot find it.
- `tenant_not_active`: the tenant of the message is not active.

The line also has the failure code of the message, such as
`delivery-refused-permanent` or `poison`, which the list route gives too.
Neither holds an error text or a value of the message.

The destination decides which resolutions it accepts (ST-SUP-RP01-LC13):

- An idempotent destination refuses `acted` with 409. To send such a message
  again is safe, and `acted` would lose what the delivery writes. These
  destinations are idempotent: `authz`, `authz.cleanup`, the audit sink, the change events, a
  subscription that a worker consumes, and each destination of an effect whose
  component declares it with `idempotent: true` in its setting
  `destinations`. For them, correct the cause and send the message again with
  `not_acted`, or use `discarded`. A destination with `idempotent: false`
  accepts `acted`: use it when the receiver already did the work.
- A destination that need not land refuses `discarded` with 409.

The caller needs the permission `resolve` on `outbox_destination:<destination>`
in its tenant. Declare the type in the authorization schema, as the schema of
this page does:

<!-- excerpt -->
```zed
definition outbox_destination {
	relation operator: user
	permission resolve = operator
}
```

A caller without the permission gets 403, the same for each destination and
each message. A message that the tenant does not hold gets 404. A message that
is not parked, or a resolution that the destination refuses, gets 409. Another
body gets 400.

Checking refuses a declaration that binds authorization when its schema does
not define `outbox_destination` with the permission `resolve`, also when the
declaration binds no mixin: the runtime serves these routes in each service on
the runtime data path. Checking also refuses a `resolve` that reaches a
wildcard subject such as `user:*`, and an entity with the resource type
`outbox_destination`.

Give `resolve` to the operators only. Checking cannot see a `resolve` that
reaches each member of a tenant, such as through a relation that every member
holds. Such a member can send a parked message again or discard it. Do not
write `resolve = nil` either: then no operator can resolve a message.

**Warning:** Do not discard a parked message of the destination `authz`
unless you apply its change in another way. The messages of `authz` are the
relationship writes and deletes of SpiceDB. When you discard a message that
removes an access, SpiceDB keeps that access: the revocation is never
applied. Send the message again with `not_acted`. The destination `authz` is
idempotent, so it refuses `acted`.

The destination `authz.cleanup` removes the relationships of rows that a call
deleted in a large number: with `DeleteAll` or `DeleteSome`, or below a deleted
row of a [tree](trees.md), or with a row that they [follow](follows.md). It has a claim slot of its own, so a large delete
holds back no new row and no revocation. STEGO uses it only when the schema
proves that these relationships give nobody a permission on a row that is left.
The members of a team can have a role on a project. The relationships of such a
type go through `authz`, before each later write of the same row. So the end of
somebody's access never waits for a clean-up.

**Note:** The deleted rows are gone for each caller of the service at the commit.
SpiceDB still holds their relationships until the clean-up is done, for some
seconds, or for minutes after a delete of tens of thousands of rows. If another
service asks SpiceDB itself about such a row, it gets the old answer until then.
Let that service read the row from this service first.

### Take the change events of another service

A worker can consume the change events of another service through a
subscription. A service has 1 to 8 subscriptions, and one worker consumes
each. See [Subscriptions](subscriptions.md).

### Move a row to another parent

An update, an upsert or a `Move` that changes a reference of a row decides
the permission that `references` names for it on two rows: the row that the
reference names before the write, and the row that it names after. So a caller
who may edit a document, but has no right on its folder, cannot take the
document out of that folder. A write that clears an optional reference
decides on the row that it leaves. A worker decides its own permission on both
rows (ST-SUP-RP10-LC05).

A deny on either row answers 404 `not_found`, as for a row that is not there,
and the write changes nothing. A write that keeps a reference does not decide
it. To let no write of a collection change a reference after the create, give
the field `writable: create`; a command can still move such a row.

### A reference held within a field

A reference can be held within a field that the row and the referenced row
must have equal. Declare it with `within` on the reference. For a Ticket of a
Project that refers to a Sprint of a Project, the reference is
`sprint_id: {relation: sprint, permission: edit, within: project_id}`.

The field must be a required reference to the same entity on both entities,
or the scope field of a collection over each entity (ST-DECL-INV93). Use
`within: none` when the reference crosses that entity on purpose, such as a
link between issues of two projects. Checking warns about a reference with no
`within` when both entities refer to the same entity.

A create, and an update that changes the reference or the field, compares the
field of the new row with the loaded referenced row before the row statement.
A difference is refused with 400, the code `invalid` and the field of the
reference, and nothing is written (ST-SUP-RP10-LC37). An update that changes
only the field must also give the loaded row of the reference that stays; the
generated CRUD handlers do this. The database holds the same rule with a
composite key (ST-SUP-RC01-OC46), so a race, a worker that gives no parent and
a move of the referenced row are refused too: a move of a sprint to another
project while a ticket of the first project refers to it gives 400 `invalid`
with the field `project_id`.
When the field that the reference is held within is optional, the database
also holds a CHECK: a row that sets the reference and leaves that field empty
gives 400 `invalid` with the field of the reference.

### A limit on the rows of one parent

`at_most` on a reference states the most rows that can name one row through it
(ST-DECL-INV127), from 1 to 10,000. For at most 20 photos of one album, the
reference is `album_id: {relation: album, permission: edit, at_most: 20}`.

A create, and an update that changes the reference, counts the rows under a lock
of that parent, so requests at the same time cannot pass the limit together
(ST-SUP-RP10-LC65). The refusal is 409 with the code `reference.full`, the field
and the limit. Requests for one parent wait for each other; those for another
parent do not. The count needs an index that starts with the reference, and
checking warns when there is none. Rows that are there when a release brings or
lowers the limit stay. A lock is of one database, so SQL that a person writes by
hand does not follow the limit.

### A failed statement

When a statement of a command, a worker or a consumer fails and the failure is
not a conflict, the runtime writes one log line `command: a statement failed`
at the level error. The line gives the command or worker, the step, the cause
class and the SQLSTATE class. It never gives a value or the database text. The
cause classes are:

| Cause | What it is |
|---|---|
| `data` | A value of the row does not fit, such as a foreign key or a check (SQLSTATE classes 22 and 23). |
| `not_granted` | The role lacks a privilege (42501). |
| `schema` | The statement does not fit the database, such as an undefined column (the other values of class 42). |
| `statement` | Another SQLSTATE. |
| `scan` | The row has other columns than the generated Scan of the entity reads. |
| `other` | An error with no SQLSTATE, such as a lost connection. |

The runtime writes at most one line for each command or worker, cause and
SQLSTATE class in each 10 seconds, with the number of lines that it held back.

From runtime v0.165.0, a statement that the database refuses with SQLSTATE
0A000 `cached plan must not change result type` is not a failed statement.
This occurs when a person drops a column and adds it again while the service
runs: the prepared statement of a connection is then stale. The runtime makes
each connection of the pool prepare its statements again, and runs the
command once more with no wait. A query answers 500 one time, and the next
call passes (ST-SUP-RP04-LC11).

### How large a value can be

Two limits hold for a value, and each is 1 MiB (1,048,576 bytes):

- **The body of a request.** A collection write over it is answered 413, and
  a command 400. JSON makes some values longer: a line break takes 2 bytes,
  and a control character 6.
- **The audit record of a change.** It holds each `public` value: the new one
  two times, in the state and in the patch, and the old one one time. Thus a
  create can hold about 520,000 bytes of public values, and a replacement of
  one value by another of the same length about 345,000 bytes. A write over
  the limit is answered 413 `too_large`, or `InvalidArgument` over gRPC, before
  the statement of the row. The answer names the limit and the field that takes
  the most, and no value. The fill does not run again, and the idempotency key
  can be used again.

The audit record does not hold a `pii` or `secret` value, so only the first
limit holds for it. Give a field that can be large a `max_length` under these
limits, so that the caller sees the bound in the OpenAPI contract.

### A value that breaks a declared constraint

Each entity checks the declared constraints of its fields before a create or
an update sends a statement: `min_length`, `max_length`, `pattern`, `min`,
`max` and the values of an enum. An optional field is checked only when it is
set. A value that breaks one is answered 400 with the code `invalid` and the
field, or `InvalidArgument` over gRPC. The reason names the constraint and its
declared bound, never the value.

When the table refuses a value that the check does not cover, the CHECK
(SQLSTATE 23514), the NOT NULL (23502) or the foreign key (23503) of a
declared field gives the same 400 with the field. A unique violation (23505)
stays 409 `conflict`. When the violated index is a declared unique key, a
`unique` field or a `unique_composite`, the answer names the fields of the key
in `field` and never a value: the detail of a generated CRUD write is `the
Organisation was not written: another Organisation has the same name, which
must be unique`, and over gRPC the status `Aborted` carries a `BadRequest`
detail with the fields. Any other conflict keeps the detail `the
<Entity> changed during the request`.

The 409 names the key. Thus a caller who may create or update the entity
learns that a row with that value of the key exists in the tenant, also a row
that the caller may not read. A unique violation told this before too, with no
name of the key. When the existence of a value must not be known across
parents, such as the name of a project in another team, do not make the field
unique in the whole tenant. Make it unique under its parent with
`unique_composite`, which holds the reference to the parent and the field,
such as `{ name: name, type: string, unique_composite: [team_id, name] }`. Then
the conflict tells only of the rows under the parent of the write. A get query of a key that is not a UUID is a missing
row: 404, or `NotFound` over gRPC, with no statement.

### A delete of a row in use

A row that another row refers to cannot be deleted. The foreign key of the
table refuses the delete, also when another request adds the other row at the
same moment. The answer is 409 with the problem code `reference.in_use`, from
a collection and from a command, or `FailedPrecondition` over gRPC. Nothing
changes, and the fill does not run again. The same request works when the
other rows are gone.

The answer does not say which rows refer to the row, because the caller may not
be allowed to see them. It does tell a caller who may delete the row that
something refers to it.

The browser client gives the error `apiCode: "reference.in_use"`. The Go SDK
gives `ReferenceInUse(status, body)`. The CLI prints the last part of the
problem type, `reference-in-use`, when the service sets `error_type_base`.

### A declared invariant

A rule across rows that the store keeps is a declared invariant under
`invariants` of the service. From postgres-adapter 6.41.0 (archetypes 3.305.0,
1.305.0) two kinds are emitted, each named by the invariant, such as
`{ name: one_active_per_room, kind: unique, on: Booking, by: [room_id], where: status = 'active' }`
and `{ name: within_budget, kind: sum_limit, on: Allocation.amount, parent: Budget.limit }`
as items of `invariants`:

- `unique` is a unique index of the tenant and the `by` fields, partial on
  `where` when it has one. A `where` compares a text or enum field with a
  quoted text, a bool field with `true` or `false`, or an integer field with a
  whole number. A write that breaks it gets 409 `conflict` that names the `by`
  fields, as a `unique_composite` does. Each `by` field is required: a unique
  index does not compare rows with no value, so an optional `by` field is
  refused. A whole number in `where` has no leading zero and is not `-0`.
- `sum_limit` is a constraint trigger on the table of `on` (the entity and the
  number field it sums). `parent` is the reference field or the referenced
  entity, and the number field of its limit. The trigger locks the parent row
  `FOR NO KEY UPDATE`, then reads the sum in a statement of its own, so two
  writers of children of one parent take turns and the second sees the row of
  the first. A fill that holds the parent from `GetForUpdate` does not
  deadlock with it. A write that takes the sum over the limit gets 400
  `invalid` that names the summed field. A second trigger on the parent table
  refuses a change that lowers the limit under the sum: 400 `invalid` that
  names the limit field. A limit that is null limits nothing, so make the
  limit field required unless no limit is meant. The parent is another entity
  that the tenant owns as it owns the child; a `shared` or `system` parent is
  refused. The trigger checks under READ COMMITTED, the level of every
  generated transaction; in a transaction of another level it gives a
  serialization failure (SQLSTATE 40001), which the runtime retries as a
  conflict.

The kind `no_overlap` is accepted by checking and refused by generation until
a generator emits it (decision ST-SUP-Q246): state the rule as a slot binding
at `before_create` and `before_update` for now. An invariant over an entity
that a schema change of the declaration changes is refused too: declare it in
a release with no change of that entity. The name of an invariant is no
column, CHECK or foreign key name of a table it is on. Add an invariant to an entity that a
release already holds only with a schema step: the release check refuses a
new index or trigger on a table of the base. For a `unique` invariant that
step is the unique change of the invariant, from postgres-adapter 6.42.0
(see [The unique change of a declared invariant](schema-changes.md#the-unique-change-of-a-declared-invariant)):
the changes of its entity before that change's first step are then no
refusal. A release of rest-crud 3.306.0 to 3.362.0 left a declared invariant
out of the database with no message: see [An invariant that an earlier release
left out](schema-changes.md#an-invariant-that-an-earlier-release-left-out).

### Outage answers

When the authorization provider does not answer in the decision time limit,
2 seconds by default, or the database cannot serve now, a command or a query
answers 503 with `Retry-After`, or `Unavailable` over gRPC. It never waits
for a provider that does not answer. The code of the answer is `undecided` for
the provider and `unavailable` for the database. The database cannot serve
now when it refuses, resets or loses the connection, or gives SQLSTATE class
08, 57P01, 57P02, 57P03 or 53300. Each such step writes one warn line
`command: the database cannot serve now` with the command and the step, at
most one line in each 10 seconds. A COMMIT whose outcome is not known stays
500, because the client must not take it as not done.

### Read your own write over gRPC

A gRPC command whose transaction wrote a tuple answers the header metadata
`authz-revocation: pending` and `authz-revocation-location` with the path
`/authz/revocations/{id}`, as the HTTP headers do. To read the write at once,
send the request metadata `authz-revocation-after` with that path or the
identity, and `prefer: wait=N` when you want a shorter wait. The query or the
stream waits at most N seconds, the wait cap (10 seconds) and half the time
that the deadline of the call leaves. It answers the last state in the header
metadata `authz-revocation`, and `unknown` for a revocation that is not yours.
A bad value is `InvalidArgument`.

### Write a child at once after its parent

A create answers `Authz-Revocation: pending` and `Authz-Revocation-Location`
until the relay writes its tuples to SpiceDB, often for less than one second.
Until then, a write that is decided on the new row, such as the create of a
child under it, gets 404. To create the child at once, send the
`Authz-Revocation-Location` of the parent's create in the header
`Authz-Revocation-After` of the child's create, and `Prefer: wait=N` when you
want a shorter wait:

```bash
curl -X POST https://<host>/api/projects/v1/projects/$PROJECT/tasks \
  -H "Authorization: Bearer $TOKEN" \
  -H "Stego-Tenant: $TENANT" \
  -H "Idempotency-Key: \"$KEY\"" \
  -H "Authz-Revocation-After: $LOCATION" \
  -d '{"title":"first task"}'
```

The write waits for that revocation before it decides, as a read does: at
most N seconds, the wait cap (10 seconds) and half the time that the deadline
leaves. Over gRPC, send the request metadata `authz-revocation-after`. Each
generated CRUD write and each declared command takes it. Its `Authz-Revocation`
names the revocation of its own write, not of the wait. From runtime v0.189.0,
a write that waited with `Prefer: wait=N` answers `Preference-Applied:
wait=<seconds>`, with the whole seconds that the wait allowed, as the status
route does.
A revocation of another tenant, or one that is still pending at the end of the
wait, does not fail the write: the write is then decided as with no header.
From runtime v0.218.0, a write that finds no place to wait while the
revocation is pending answers 503 `revocation_pending` with `Retry-After: 1`
(see "Waiter limits and the answer `revocation_pending`"). A
value that is not a revocation is 400, or `InvalidArgument` over gRPC. The
browser proxy of a browser-service sends the header to the API as it is.

A Provision that grants admins or workers answers `Authz-Revocation: pending`
with no location. Send `Prefer: wait=N` with the Provision to wait for the
grants. When the answer says `complete`, the first command of an admin is
decided with the grant. A wait that stays pending for the whole wait cap
writes the warn line `authz.revocation.pending_past_cap`: check that the
worker mode, which runs the relay, runs.

With no opt-in, one command cannot do this. When a fill creates a row and
then a row that refers to it, with the loaded value that the first `Create`
returned, the runtime decides the reference at SpiceDB. SpiceDB does not
hold the tuples of the new row before the relay writes them after the
commit, so the decision is a deny: `Create` gives `command.ErrNotFound`,
the command answers 404 `not_found`, and the transaction commits nothing
(ST-SUP-RP10-LC05-T26). Then create the row in one call and the rows that
refer to it in a second call that sends `Authz-Revocation-After`, and make
each call idempotent.

From runtime v0.209.0 (rest-crud 3.279.0, rpc-service and browser-service
1.279.0), a command or a worker can declare `creates_with_children: true`
(ST-SUP-Q221, ST-SUP-RP10-LC59, ST-DECL-INV108), beside its `writes`, such
as a command `add-cost-item` with `writes: [Org, CostItem, PriceHistory]`,
`resource_type: org` and `permission: catalog_edit`.

Then the `Create` of a row that refers to a row that a `Create` of the same
attempt wrote is decided with no call of SpiceDB, only when validate proved
from the schema that the decisions and tuples of the first create give the
permission of the reference. The fill does not change: it gives the loaded
value that the first `Create` returned, as before. Use that value only: a
value of a later `Update` or a `Get` of the row is decided at SpiceDB, and the
value of a `Create` whose row a later `Update` or `Delete` changed is an
internal error.

- **The union-subset rule.** Holding D proves X when D is a term of X's
  union, directly or through more unions only; arrows are followed when
  they are plain (`->` or `.any()`). `view = edit + reader` proves `view`
  from `edit`, and so does `view = edit2 + reader` with
  `edit2 = edit + member`. Any intersection (`&`), exclusion (`-`),
  `.all()`, caveat or expiration on that path makes it unprovable, and so
  does a subset that is not a term: `edit = owner + admin` does not prove
  `view = owner + admin + member`.
- **What counts as held.** Only what the runtime decided: a command decides
  the permission that the reference names, or its own; a worker decides its
  own permission, whatever the reference names; a consuming worker also
  decides the stager's, which is proved only from the stager's decisions. A
  caller relationship of the new row counts for the caller. An optional
  reference is never a witness.
- **What it does not cover.** The command's own permission on the new row
  (a `Get`, `Update`, `Relate` of it after its create), a move to a new
  parent, also from or to a row that this attempt created, and an update or
  a delete of a new child are decided at SpiceDB as today. So is every reference while the schema that SpiceDB serves is
  not the one compiled into the pod's own release (a rolling deploy of a
  newer schema: up to about 7 s after it is served, an older pod can still
  use its proof), or when SpiceDB does not answer.

Validate refuses the opt-in when no reference has a proof, and warns
`new-reference-decided` of each reference that has none. Each such
decision writes the info line `command.reference.decided_by_create`.

### Act at once on a row that another user created

A second user of the same tenant can also act at once on a new row, such as
accounts receivable that converts a job that a sales user just created. Give
the second user the `Authz-Revocation-Location` of the create, such as in the
page or the message that names the new row. The second user sends it in
`Authz-Revocation-After`, with `Prefer: wait=N` if needed, and the command or
the read waits for the revocation before it decides (runtime v0.187.0;
before, it was decided as with no header and got 404 until the relay wrote
the tuples, in walkthrough 22 for 0.2 to 0.4 s):

```bash
curl -X POST https://<host>/api/erp/v1/jobs/$JOB/convert \
  -H "Authorization: Bearer $SECOND_USER_TOKEN" \
  -H "Stego-Tenant: $TENANT" \
  -H "Idempotency-Key: \"$KEY\"" \
  -H "Authz-Revocation-After: $LOCATION" \
  -H "Prefer: wait=5" \
  -d '{}'
```

The wait gives the second user nothing but time. The decision is the
permission of the second user: a user with no permission on the row still
gets 404 after the wait. A read gives `Authz-Revocation: unknown` for a
revocation that the reader did not make, also after the wait, and the status
route `/authz/revocations/<id>` answers 404 to each user but the maker. A
revocation of another tenant is not found, and the request does not wait.
Thus the location never reads data of another tenant and never tells that a
row exists. The length of the wait still tells the holder of the location
when the revocation of the create completed, because the wait ends then. This
is true in the same tenant only. Give the location only to users who may know
when the create completed.
This is the recommendation (a) of the open question ST-SUP-Q206.

### See your own earlier writes in a later command

Until the relay writes the relationships of a new row to SpiceDB, often for
less than one second, the row has no viewers. A command, a query and a
worker then decide the row as denied, also for the user who created it:

- A list leaves the row out, and tells nothing about it.
- A read, a `Get` in a fill, or a command on the row gives 404 `not_found`.

This is on purpose. SpiceDB holds no relationship of the row yet, so no
consistency option can show it, and a pending relationship can also take
access away. Thus a row is never shown before its relationships exist. Only
a consuming worker is told: it gets the retryable outcome `relations_pending`
(ST-SUP-RP10-LC17). A command is not told, and it does not answer 503 for a
hidden row (decision ST-SUP-Q256).

This can surprise a flow of two commands. For example, the first move of a
lead creates a hand-off activity, and the next move lists the open activities
of the lead to close them. Inside the relay lag, the list does not hold the
new activity.

You have two ways to see the row:

1. **The client sends the revocation.** Each write answers
   `Authz-Revocation: pending` and `Authz-Revocation-Location`. Send that
   location in `Authz-Revocation-After` of the next request, with
   `Prefer: wait=N` if needed. The request waits for the revocation before it
   decides (see [Write a child at once after its
   parent](#write-a-child-at-once-after-its-parent)). This works for any
   user of the tenant who has the location (see [Act at once on a row that
   another user created](#act-at-once-on-a-row-that-another-user-created)).
2. **The command waits for the caller's own writes.** From runtime v0.235.0
   (command 1.35.0), declare `waits_for_own_writes: true` on the command, as
   `place-order` of the example service does. Its list `stock-of-warehouse`
   then holds each stock item that the same clerk created just before:

   <!-- excerpt -->
   ```yaml
     - name: place-order
       writes: [Order, StockItem]
       reads: [Warehouse]
       resource_type: order
       permission: edit
       resource_member: order_id
       fill: place-order
       route: POST /orders/{order_id}/place
       effects:
         - {name: fulfill, destination: fulfillment}
       refusals:
         - {name: short_stock, code: stock.short, status: 409}
         - {name: not_draft, code: order.not_draft, status: 409}
       lists:
         - name: stock-of-warehouse
           entity: StockItem
           filter:
             - {field: warehouse_id, op: equals, param: warehouse_id}
       waits_for_own_writes: true
   ```

   Before the decision, the command reads the revocations of the caller's own
   writes in its tenant that are still pending, and waits for them, as if the
   request had sent each of them in `Authz-Revocation-After`. It needs no
   header, so a browser page or a script gets the guarantee with no change.
   After the wait, the command sees each row that the same caller created.

How the wait of `waits_for_own_writes` works:

- It waits only for revocations that the same caller (principal) made in the
  same tenant, made within the wait cap (10 seconds) before the request, that
  are not complete, and that have no parked and no discarded tuple. It waits
  for at most 16 of them, the newest first.
- It waits at most the wait cap in all, and at most half the time that the
  deadline of the request leaves. A revocation that is still pending at the
  end of the wait does not fail the command: the command then decides as it
  does with no wait. A caller with no pending write does not wait.
- A request that also sends `Authz-Revocation-After` waits for that
  revocation first, and then for its own writes. Each wait can take up to the
  wait cap, so the request can wait up to twice the wait cap (20 seconds).
  With a deadline, the first wait takes at most half of the time that is
  left, and the second at most half of the rest: at most three quarters of
  the deadline in all.
- It holds no database connection while it waits, and it uses the waiter
  limits. Over a limit with a write still pending, the command does not run
  and answers 503 `revocation_pending` with `Retry-After: 1` and
  `Authz-Revocation: pending`, or `Unavailable` over gRPC (see [Waiter limits
  and the answer `revocation_pending`](#waiter-limits-and-the-answer-revocation_pending)).
- It sends no `Authz-Revocation` from the wait: that header names the
  revocation of the command's own write.
- It gives the command only time. Each decision after the wait is the
  caller's own, so the command reads nothing that the caller may not read.
  A pending write that takes access away is waited for too.
- It costs time only while the caller has pending writes: up to the relay
  lag, usually less than one second.

It does not cover a row that another user created: that user's writes are
not the caller's own. For such a row, give the second user the location of
the create (way 1). The migration job of runtime v0.235.0 adds the index
`authz_revocations_pending` on `authz_revocations (tenant_id, principal,
created_at DESC)` of the pending rows, which the read of the wait uses. Its
step `authorization_index` builds it with `CREATE INDEX CONCURRENTLY`, so the
build blocks no write.

### Send an upsert again

A client that lost the answer of an upsert can send the same upsert again at
once. When the first one made the row, the second one answers 428, because the
row exists and the request names no version of it (see [The version of a
row](row-versions.md)). Nothing changes: read the row. When it has your
values, the first upsert was done. Otherwise send the upsert again with the
version that you read.

Inside the relay lag, SpiceDB lets nobody see the new row, so the second
upsert does not find it and tries to insert it. The unique key refuses that
insert. Then the upsert waits for the caller's own pending writes, as a
command with `waits_for_own_writes: true` does, and runs once more:

- An upsert whose insert meets no unique key does not wait, also when the
  caller has many pending writes.
- The second run decides in SpiceDB, as the first one does. The service never
  updates or shows a row because the caller made it. A key that a row of
  another user holds, which the caller may not see, stays 409.
- The wait has the bounds of `waits_for_own_writes`: at most the wait cap (10
  seconds) and half of the time that the deadline leaves, for writes made
  within the wait cap. When the caller's write is still pending after that,
  such as with a relay that is stopped, the answer is 409.
- Over a waiter limit with a write still pending, the upsert writes nothing
  and answers 503 `revocation_pending` with `Retry-After: 1`. Send it again
  after that time.
- The before slots of the upsert run again in the second run, as they do when
  a command runs again after a conflict.

An `If-Match` that you send inside the relay lag answers 412. Send the location
of the first write in `Authz-Revocation-After` with it, so that the upsert
waits first.

### Waiter limits and the answer `revocation_pending`

A request that sends `Authz-Revocation-After` waits in the service, and the
service bounds how many requests wait at one time. These are the waiter
limits of the runtime (`authz.Config`):

| Limit | Setting | Default |
|---|---|---|
| Waits in all | `Waiters` | 100 |
| Waits of one tenant | `TenantWaiters` | 10 |
| Waits of one caller (principal), over all its tenants | `PrincipalWaiters` | 4 |
| Longest wait | `WaitCap` | 10 seconds |
| Requests of one caller that share one wait | none (`authz.SharedWaitCallers`) | 16 |

From runtime v0.218.0, the requests of one caller for one revocation share
one wait. They use one place of each limit and one poll of the database.
Thus a page that sends six reads of a new object, each with the location of
its create, makes one wait, and each read shows the object when the
revocation is complete. Thus the limit of 4 of one caller counts the
different revocations that the caller waits for at one time, not its
requests. At most 16 requests share one wait: a request past them finds no
place, as a request over a limit does.

A request that finds no place does not wait. It reads the state of the
revocation once. When the revocation is still pending, the request does not
run, because its answer would not show the write yet, such as a 404 for the
new object. It answers:

- HTTP: `503 Service Unavailable` with `Retry-After: 1`, the problem code
  `revocation_pending`, and `Authz-Revocation: pending`, or `unknown` for a
  revocation that you did not make.
- gRPC: `Unavailable` with the message `revocation_pending`.

This answer is not final. Send the same request again after `Retry-After`.
You can also wait on the status route `/authz/revocations/<id>` with
`Prefer: wait=N`, and then send the request again. The status route also
finds no place over a limit: from runtime v0.219.0 it then answers `200`
with the state `pending` and `Retry-After: 1` at once, so ask it again after
that time. The browser client gives
the error `apiCode: "revocation_pending"` with `retryAfter: 1`. The Go SDK
gives `RevocationPending(status, header, body)`, which tells this answer and
its retry time. A 503 with another code, such as `unavailable`, is a database
or an authorization provider that cannot serve now. The OpenAPI document
gives the 503 of each read, list and write with these headers (decision
ST-SUP-Q238).

### Release notes for runtime v0.238.0

Runtime v0.238.0 holds each change of runtime v0.237.0 too.

- A query whose caller went away answers 499 (client closed request), not
  500: when the context of the request ended with `context.Canceled`, which
  the server sets when the client closes the connection or cancels the call,
  and the query failed only because of that cancel (a statement that the
  cancel ended, or an authorization check whose call was cancelled,
  `authz_provider_canceled`). `query.Serve` answers 499 with the code
  `client_closed` and no `Retry-After`, `query.ServeRPC` answers `Canceled`,
  and `query.CallerGone` tells such an error to generated handlers. The
  runtime writes one DEBUG line `query.caller_gone` and no WARN line
  `query.authz.undecided` and no ERROR line `query.fill.failed` for it, and
  the completion log `http.server.request.completed` of a 499 is INFO
  (decision ST-SUP-Q260). A deadline (`context.DeadlineExceeded`, such as the
  decision time limit, the statement timeout or a deadline of the server), a
  cancel while the caller still waits, and every other failure keep their
  answers and log lines: 500, or 503 with `Retry-After` (ST-SUP-Q140).

### Release notes for runtime v0.237.0

Runtime v0.237.0 holds each change of runtime v0.236.0 too.

- Dependencies: the module states go 1.26.12 and requires golang.org/x/net
  v0.64.0, which fixes GO-2026-7052 (CPU use in ReverseProxy when forwarding
  many trailers); go mod tidy also moves golang.org/x/crypto, x/sync, x/sys
  and x/text. No package of the runtime changes, and no behaviour changes.

### Release notes for runtime v0.236.0

Runtime v0.236.0 holds each change of runtime v0.235.0 too.

- Behaviour change: a command's `Get` (no lock) of a row of a child entity
  decides the read permission of each parent entity with a resource type on
  the row that the child refers to, as the caller (security review sec-104,
  I1; ST-SUP-RP10-LC13). Before, it decided only the tenant. A child row
  needs the read of every such parent: a line under an order and a catalog
  item is not found for a user who can read only the order. A caller who
  holds the command's or the reference's permission on the parent but not
  its read now gets not found, and each such read makes one more call to the
  authorization provider. New fields `command.Reference.ReadPermission` and
  `ReadPublic`, which the generated code fills for the reference of a child
  entity to an entity with a resource type; a command's read of a child
  whose reference has neither is an internal error. A worker does not
  decide it. The command generator refuses a child of an entity with no
  declared read, and a child of a child (security review sec-105, L1, M1).
- The schema check of the start (`manifest.Check`) and of the migration Job
  (`manifest.CheckCatalog`) refuse a database whose server encoding is not
  UTF8, such as SQL_ASCII, with `manifest.ErrEncoding` (erp-demo#133). Before,
  such a database started, and a prefix search (`^=`) answered 500. Make the
  database again with `ENCODING 'UTF8'`.
- The start's refusal of a ledger row with another digest names the migration
  and no digest, as the refusal of a migration of a later release does
  (security review sec-95).

### Release notes for runtime v0.235.0

Runtime v0.235.0 holds each change of runtime v0.234.0 too.

- A command can declare `waits_for_own_writes: true` (command 1.35.0). Then
  `Serve` and `ServeRPC` wait, before the decision, for the pending
  revocations of the caller's own writes in its tenant, so the command sees
  each row that the caller wrote in an earlier command (ST-SUP-RP10-LC60,
  ST-SUP-RC32-OC32, decision ST-SUP-Q256 (a)). New field
  `command.CommandSpec.WaitsForOwnWrites`, which the generated code fills, and
  new method `authz.Runtime.WaitForOwn` (ST-SUP-RP06-LC27). A command that
  does not declare it does not change.
- The migration job adds the lookup index `authz_revocations_pending` on
  `authz_revocations (tenant_id, principal, created_at DESC) WHERE
  completed_at IS NULL AND parked = 0 AND discarded = 0`, and the manifest of
  the authorization tables names it (ST-SUP-RP06-LC23). Its new step
  `authorization_index` builds it with `CREATE INDEX CONCURRENTLY`, outside a
  transaction, so the build blocks no write (`authz.BuildPendingIndex`). A
  run with a valid index of that definition changes nothing; an index that a
  failed build left invalid is dropped and built again by the next run. See [See your own
  earlier writes in a later
  command](#see-your-own-earlier-writes-in-a-later-command).

### Release notes for runtime v0.234.0

Runtime v0.234.0 holds each change of runtime v0.227.0 too. Runtime v0.228.0
and v0.231.0 were tagged from heads whose CI failed (a test import cycle, then
an API check) and v0.234.0 replaces both: use v0.234.0. It fixes the
production outage of 2026-12-04, in which a stalled database took all the
connections of the runtime role.

- The release report of a process (`lease.StartBeat`, ST-SUP-RP09-LC14) holds
  at most one connection of the pool. A report that the database does not
  answer within one interval (10 s) sends the server a cancel request, again
  each interval, and keeps its connection until the server answers; then the
  pool closes that connection. When the server has not answered two intervals
  after that limit, as on a half-open connection after a failover, the report
  closes the socket and the next report opens a new connection, so a stall
  leaves at most one backend behind each 30 s. A report that is due while the
  last one has not returned is skipped and counts as failed
  (`lease.release_report.failed`). The release reports have no server-side time
  limit: the cancel requests of the client and the lock timeout of 1 s of
  `release_beat` bound them, and `release_beat` is the same SQL as before.
  Before, the report left its call at 10 s and the next report opened a new
  connection, so a stall of the database took one connection of each process
  every 10 s until the role had none left (SQLSTATE 53300).
- A periodic job of the controller (`lease.Periodic`, ST-SUP-RP09-LC13) whose
  run failed runs again after 5 s, a wait that doubles with each failed run in
  a row, at most its interval (`lease.DefaultFailRetry`, new field
  `PeriodicConfig.FailRetry`). A failed run still makes the controller not
  ready until a run succeeds, but that is now seconds after the cause ends, not
  one interval later (decision ST-SUP-Q258 (a)).

### Release notes for runtime v0.227.0

Runtime v0.227.0 holds each change of runtime v0.226.0 too.

- A command can declare `reads: [Entity]`, as a worker can. Its fill gets a
  read-only repository `<Entity>Reader` with `Get` and `List` only, and values
  `<Entity>View` with no secret field. Each row is decided with the read or
  list permission of the entity as the caller (ST-SUP-RP10-LC53,
  ST-SUP-RC32-OC31, decision ST-SUP-Q257 (a)). New field
  `command.CommandSpec.Reads`, which the generated code fills; `NewCommand`
  refuses an entity of `Reads` that is not read-only, a read-only entity in
  `Writes`, one entity in both, and a list of an entity that the command
  neither writes nor reads. A list of a read-only child decides the read
  permission of the parent as the caller, and `Effects().Stage` refuses a
  value that the command only reads. See [An entity that a command only
  reads](#an-entity-that-a-command-only-reads).

### Release notes for runtime v0.226.0

Runtime v0.226.0 holds each change of runtime v0.225.0 too. It changes only
the differential test of the schema check (security review sec-102, C1 and
C2): a test fix, with no change to the code that a service runs.

### Release notes for runtime v0.225.0

Runtime v0.225.0 holds each change of runtime v0.224.0 too.

- The schema check (`manifest.Check`, at the start of `service.New`, and
  `manifest.CheckCatalog` of the migration job) reads the catalog of all the
  tables, partitions and functions of the manifest in one statement, and the
  relations and functions that the search path could put before them in one
  more, in its one read-only transaction on one connection. Before, it read
  about 17 statements for each table, one after the other. The faults, their
  order, the faults that block, and the sync functions that it accepts do not
  change (decision ST-SUP-Q254). A check of 40 tables makes 17 statements in
  place of 734; the stage `runtime.schema_manifest` of user-management takes
  about a third of its time at 0.2 ms to the database, and less at more.

### Release notes for runtime v0.224.0

Runtime v0.224.0 holds each change of runtime v0.223.0 too.

- `service.New` runs the steps that wait on the network at the same time
  where they do not depend on each other. The key set (`STEGO_AUTHN_KEYS_URL`,
  the discovery document of the issuer and its key document, or a file) loads
  from the start, beside the steps of the database. After the schema check,
  the audit pool, the pool of the charges and the connection to SpiceDB with
  its health check open together. The schema check still runs before any of
  them (ST-SUP-RP14-LC06). `New` takes the result of each step at its place in
  the order of the steps, so a refused start gives the same error, stage and
  fault class as before: the error of the first step in that order that
  failed. A step that `New` does not take is stopped through its context, and
  what it opened is closed.
- `service.New` logs one line `service.start.stage` for each stage of the
  start, with `stage`, `duration_ms` and `start_ms`, and one line
  `service.start.runtime` with its duration. The stages are named by the
  constants `service.Stage*`; the loads of the key set are the stages
  `runtime.authn.discovery` and `runtime.authn.key_document`
  (`authn.KeySource.Timed`, `authn.LoadDiscovery`, `authn.LoadKeyDocument`).
- `otel.GeneratedEvent` holds the events `service.start.stage` and
  `service.start.completed`, which the package main of a generated service
  writes after `service.listening` (archetypes 3.312.0 / 1.312.0).

### Release notes for runtime v0.223.0

Runtime v0.223.0 holds each change of runtime v0.222.0 too.

- `service.New` refuses a database whose migration ledger holds a row that
  the release does not hold (`Parts.Migrations` and `Parts.Release`),
  whatever its name, unless the row has a `compatible_with` set and the
  release holds each migration that the set names. Parts with no
  `Parts.Migrations` (an earlier generator) get the check only for the rows
  after `Parts.Release` in the byte order of the names. A row with no set, or a ledger with no column
  `compatible_with`, needs an exact match. This is the rule of the ledger
  check of the migration job (ST-SUP-RC01-OC28; decision ST-SUP-Q252 (b)), so
  a rollback to a release before a contract step stops at the start, before
  the release report. The error is `service.ErrMigrationLedger` at the stage
  `service.start.migration`, with the fault class `migration.later` and the
  cause class `migration_later`. The error and the log line
  `service.start.migration_refused` name the migrations only: no digest, and
  a fixed text in place of a set value that is not a migration name. A set
  with a NULL or empty element, or a set that does not read as a list of
  names, refuses too; a ledger that the check cannot read fails the start
  with an error that is not `ErrMigrationLedger`.

### Release notes for runtime v0.222.0

Runtime v0.222.0 holds each change of runtime v0.221.0 too.

- `authn.KeySource` has the new field `KeyID`, only for a `PEMFile`. With a
  PEM key file and no key ID, `Verify` now accepts a token whatever its
  `kid`, and still verifies its signature against the one key; before, it
  refused every token that named a `kid`, and Keycloak and most issuers
  always send one. With a key ID, `Verify` accepts only a token whose `kid`
  is that key ID, and the 401 names the cause: the challenge
  `Bearer error="invalid_token", error_description="the key ID of the token
  is not the declared key ID"` and a problem detail that says so. The cause
  is named only for a token that the key signed and that passes each other
  check, and no answer holds a key ID (ST-SUP-RP13-LC19; security review
  sec-86 N5). `service.Auth` and `service.Settings` have the field `KeyID`,
  which the runtime wiring gives from the `key_id` setting of jwt-auth.
- `authz.Runtime.WaitFor` does not change; ST-SUP-RP06-LC24-T07 now also
  proves a read that fails as the wait ends (security review sec-85 R1).

### Release notes for runtime v0.221.0

Runtime v0.221.0 holds each change of runtime v0.220.0 too.

- `authz.Runtime.WaitFor` and `WaitInTenant` answer the last read of the
  revocation before the wait ends. When the end of the wait (the wait of the
  caller or the wait cap) and a read came at the same time, a call could
  answer from the result before that read: `ErrRevocationNotFound` in place
  of pending, so the status route answered 404 and a read with
  `Authz-Revocation-After` answered with `Authz-Revocation: unknown`, or
  pending in place of complete (ST-SUP-RP06-LC24-T07; the flaky test
  ST-SUP-RP06-LC26-T02). The API does not change.

### Release notes for runtime v0.220.0

Runtime v0.220.0 holds each change of runtime v0.219.0 too.

- A list search takes the condition `field ^= 'text'` on a field of the new
  kind `query.KindString`, a public string field in the search: the field
  matches when it starts with the text in any case (decision ST-SUP-Q244,
  ST-SUP-RP11-LC25). A `%`, `_` or `\` of the text matches only itself.
  `query.ParseSearch` refuses `^=` on a field of another kind, such as an
  enum or a ref (`query.KindText`), and an empty text. Substring and
  full-text search stay out.
- `query.Equal` has the new field `Prefix`, and `query.Spec` the new field
  `Prefixed`, the columns with a prefix index. With `Prefix` true,
  `Repository.List` keeps the rows whose column, in lower case, starts with
  the text in lower case: the statement compares the lower-case copy of the
  column, `query.LowerColumn(column)`, a stored generated column of the C
  collation, with a range from `lower($n)` up to the next text that does
  not start with it, with the text bound as a parameter, in the same
  statement as the tenant scope, the permission search and the order. The
  operators of the range are leakproof, so under row-level security the
  prefix index of the tenant column and the copy serves it (security review
  sec-73, M2). The cursor of a prefix filter is refused for the equal filter
  of the same text. `List` refuses a prefix condition with an empty text, a
  value that is not a text, a column whose declared type in `Spec.Types` is
  not text, or a column that `Spec.Prefixed` does not name.
- `manifest.Column` has the new field `Generated`: the column must be a
  stored generated column of exactly that expression, as `pg_get_expr`
  gives it, with the C collation, such as the copy `name_lower` of
  `lower(name)`. On the table of a declared entity, the schema check takes a
  generated column that the manifest does not list only in the exact form of
  the copy of a later index step, `manifest.LowerColumn` (ST-SUP-RP15-LC01).

### Release notes for runtime v0.219.0

Runtime v0.219.0 holds each change of runtime v0.218.0 too.

- The revocation status route, `GET /authz/revocations/{id}`
  (`command.ServeRevocationStatus`), sends `Retry-After: 1` with its answer
  200 `pending` when the request found no place of a waiter limit, so it did
  not wait. Before, it answered 200 `pending` at once with no `Retry-After`
  (ST-SUP-RP06-LC26, review of PR #63).
- `pgconn.Open`, `pgconn.OpenOwner` and `pgconn.Guard` refuse a connection
  string that does not parse with the error `tenant: the connection string
  does not parse`, which holds no part of the string and wraps no error.
  Before, the error wrapped the `*pgconn.ParseConfigError` of pgx, whose
  field `ConnString` holds the password (security review sec-46c,
  ST-SUP-RP04-LC09).
- New tests only: the 405 with `Allow: POST` of `GET <base
  path>/stego/tenants` with no tenant list (ST-SUP-RC27-OC16-T04), the dead
  letter of a message whose conflicts ran out of attempts
  (ST-SUP-RP01-LC12-T03) and a tenant claim of 64 four-byte characters
  (ST-SUP-RP13-LC13-T01).

### Release notes for runtime v0.218.0

Runtime v0.218.0 holds each change of runtime v0.217.0 too.

- The waits of one principal for one revocation share one wait: one place of
  each waiter limit and one poll. Each call still ends at its own wait, the
  wait cap or its context (decision ST-SUP-Q238 (c), ST-SUP-RP06-LC24).
- `authz.RevocationStatus.OverLimit` tells that a call of `WaitFor` or
  `WaitInTenant` that asked for a wait found no place, so it read once.
- A read or a write over a waiter limit whose revocation is still pending
  does not run. `query.AwaitWrite`, `query.AwaitWriteRPC`,
  `command.AwaitRevocation`, `command.AwaitRevocationOn` and
  `command.AwaitRevocationRPC` give `ErrRevocationPending`
  (`authz.ErrRevocationPending`). `query.AwaitWrite` and
  `command.AwaitRevocationOn` also set `Retry-After: 1` and
  `Authz-Revocation` on the HTTP answer. `command.Serve` and the generated
  handlers answer 503 with the code `revocation_pending`, and gRPC
  `Unavailable` (decision ST-SUP-Q238 (b), ST-SUP-RP06-LC26). Before, a
  read answered 404 with `Authz-Revocation: pending`, and a write was decided
  as with no header.
- At most `authz.SharedWaitCallers` (16) calls share one wait. A call past
  them is over the limit, as a call that finds no place (security review of
  PR #63, L1).

### Release notes for runtime v0.217.0

Runtime v0.217.0 holds each change of runtime v0.216.0 too.

- A dead letter of the outbox keeps the failure code of its last attempt
  when its attempts run out, such as the code that the handler gave with
  `outbox.WithFailureCode`. Before, the worker wrote `attempts-exhausted`
  over that code, so the person who read the dead letter did not see the
  last failure of the partner (ST-SUP-Q233 (b), ST-SUP-RP01-LC16).
- `outbox.DeadLetter.Cause` gives the cause class of the park, one of
  `outbox.ParkCauses()`, such as `attempts_exhausted` or `refused`. The
  queue table has the new nullable column `park_cause`. The migration adds
  it when it is not there, and changes no row. A message that an earlier
  release parked has no cause in its row: `DeadLetters` gives it the class
  of its failure code, and `not_understood` for the codes `not-understood`,
  `authz-payload-newer`, `authz-relation-unknown` and `authz-type-unknown`,
  with which an earlier release parked a message that no handler read.
- The relay function `stego_outbox.move` has a new overload with the cause
  as a thirteenth argument `p_cause`, with no default. The move of twelve
  arguments stays, as a move with no cause: a worker of the earlier release
  that calls it during a rollout moves its messages. The migration of an
  earlier release, run again over this one, replaces only the move of twelve
  arguments, so no call matches two moves; run the migration of this release
  again to make it the move with no cause again (security review sec-52, L1).
- A parked poison message of the Kafka inbox goes back to pending after the
  earlier message of its key is done only when its cause is `refused`. A
  message whose attempts ran out with the code `poison` stays parked.
- An alert line `outbox.parked` of a message whose attempts ran out names
  the last code of the handler in `failure_code`, and `attempts_exhausted`
  in `cause`, as before.

### Release notes for runtime v0.216.0

- `pgconn.ConnectFailure` gives the error of a failed connect of the runtime
  library's connectors: the pools of `pgconn.Open` and `pgconn.OpenOwner`,
  and the listener session of `pgconn.Listen` (ST-SUP-RC01-OC13). Its text is
  `tenant: the database connection failed`, with `: SQLSTATE <code>` when
  the server refused the connection. It keeps no part of the pgx error: the
  `*pgconn.ConnectError` of pgx holds the configuration with the password,
  and the texts of pgx and of the server name the user, the database and the
  host, which a password that the URL does not encode can fill (security
  review sec-46b, N1). Its chain holds only a `*pgconn.PgError` with the
  SQLSTATE, the end of the context when the context ended, and the errors of
  the standard library that class the cause, each with no value of the
  connection. `tenant.Unavailable` reports it as it reported the pgx error.
  A refusal of the pooler guard after the connect does not change.

### Release notes for runtime v0.215.0

- `query.Spec.Unsearched` gives the columns of the fields of an entity that
  are out of the search: a string field with `searchable: false`, or with a
  `max_length` over 500 characters and no `searchable` setting.
  `Repository.List` refuses a filter condition and an order field on such a
  column with `query.ErrBadRequest`, before it reads a row. The error names
  the field and the entity, and holds no value (ST-SUP-RP11-LC24). Before,
  only the generated list handler refused these fields, so a query fill
  could filter or order by a column with no search index (security review
  sec-22, I2).
- `query.NewEntity` refuses a name in `Unsearched` that is not one of the
  columns, and keeps its own copy of the list.
- The query generator of query 1.9.0 and the rest-api generator of rest-api
  4.46.0 give `Unsearched` to each entity. The views of rest-api keep the
  scope and the implicit fields of each collection out of it, because the
  generated list filters on them by itself.

### Release notes for runtime v0.211.0

- A read of an entity with a `pii` field and a `jsonb` field answers again
  (erp-demo G11). Before, each read, list and fill `Get` or `List` of such
  an entity answered 500: a `jsonb` column scans as bytes, and the read
  audit had no encoding for bytes.
- `query.Spec.Types` gives the declared type of each column
  (`query.ColumnType`: `ColumnText`, `ColumnInt`, `ColumnFloat`,
  `ColumnBool`, `ColumnTime`, `ColumnBytes`, `ColumnJSON`). The read audit
  converts each value by this type: a `json` column is its JSON value, which
  the audit redacts at any depth; a `bytes` column is the standard base64
  text of its bytes, also when the bytes are JSON text; NULL is null. The
  query generator of query 1.8.0 gives `Types` to each entity with a `pii`
  field.
- `query.NewEntity` refuses an entity with a `pii` field when a column has
  no type, and any entity that declares an unknown type or a type of a
  column that it does not have. A value that is not of its declared type
  fails the read with no result; the error names the column and the type,
  never the value.
- A query fill that ends with 500 writes one error line `query.fill.failed`
  with the query and a fixed cause class (`fill_error`, `audit`, `closed`,
  `panic`, `deadline` or `canceled`) and `held_back`, at most one line for
  each query and class in ten seconds. The line holds no error text, no
  value and no ID. A refusal, a missing row and a bad request write no line.
- rest-crud 3.281.0, rpc-service 1.281.0 and browser-service 1.281.0 pin
  this runtime. It holds each change of v0.209.0 too.
- API against v0.209.0: added `query.ColumnType`, its constants and
  `query.Spec.Types`. A hand-written `query.Spec` of an entity with a `pii`
  field must now give `Types`.


### Release notes for runtime v0.208.0

- A refusal before the router gives its fixed problem code to the access
  line of the request (`otel.SetErrorCode`): the 401 of the authentication
  its code, such as `SVC-AUT-001`, and the tenant check
  `tenant.not_provisioned` for 403, `unavailable` for 503 and `internal` for
  500 (erp-demo production run, ST-SUP-Q210). The code is the fixed code of
  the problem, never a token, a claim or the tenant. From otel-tracing
  1.26.0, the local access line of each request with a status of 400 or
  more holds it as `stego.error_code`; the line of an answer before the
  router still has no `http.route`.
- The telemetry runtime that otel-tracing generates imports no package of
  the runtime library: it gives each request a place under the key
  `otel.SharedErrorCodeKey`, an unnamed struct type, which
  `otel.SetErrorCode` fills and `otel.ErrorCode` reads too.
- `otel.SetErrorCode` also takes upper-case letters, for the fixed codes of
  the problem documents such as `SVC-AUT-001`. A code with any other
  character, such as a space, is still ignored.
- rest-crud 3.277.0, rpc-service 1.277.0 and browser-service 1.277.0 pin
  this runtime. It holds each change of v0.206.0 too.
- apidiff against v0.206.0: compatible (added `otel.SharedErrorCodeKey`).

### Release notes for runtime v0.203.0

- `STEGO_SPICEDB_CA_FILE` names a PEM file of certificate authorities that
  the connection to SpiceDB adds to the system roots, for a SpiceDB whose
  certificate a private authority signs (jsell-rh/stego#514, decision
  ST-SUP-Q217 (a), ST-SUP-RP14-LC14). `ReadSettings` and
  `ReadMigrationSettings` read it with the checks of the key files, and
  `DialSpiceDB` verifies SpiceDB with `SpiceDB.Roots`. With no value the
  roots are the system roots, as before. spicedb-authz 1.7.0 states the
  variable; rest-crud 3.271.0, rpc-service 1.271.0 and browser-service
  1.271.0 pin this runtime. It holds each change of v0.202.0 too.
- From rest-crud 3.272.0, rpc-service 1.272.0 and browser-service 1.272.0, the
  module path is `github.com/910-software-solutions/stego/registry/runtime`.
  The tag `registry/runtime/v0.203.0` of the repository
  github.com/910-software-solutions/stego holds the new path.
- apidiff against v0.202.0: compatible (added `service.SpiceDB.Roots` and
  `service.SpiceDBCAFileSetting`).

### Release notes for runtime v0.202.0

- The WARN line `command.database.unavailable` names `sqlstate_class`, the
  class of the SQLSTATE of the error, such as `53` for a full disk (53100)
  or no memory (53200), `57` for a server that shuts down and `08` for a
  lost connection, or `none` for an error with no SQLSTATE (security review
  of PR #499, L1). It never names the full code or the message.
- apidiff against v0.198.0: compatible (no change of the exported API).

### Release notes for runtime v0.198.0

- A database that takes no new connection is unavailable (walkthrough 26,
  U-503). `tenant.Unavailable` now counts SQLSTATE 55000 when the
  connection is made, such as after `ALTER DATABASE ... ALLOW_CONNECTIONS
  false`, 57P05 (an idle session that the server ended) and 53000, 53100
  and 53200 beside 53300. Thus such a request gets 503 with `Retry-After`
  and the code `unavailable`, not 500 `internal`. A 55000 of a statement,
  such as `currval` before `nextval`, stays 500.
  The code `unavailable` comes from the tenant check, which reads the tenant
  list. The tenant check keeps each answer for at most 5 s
  (`tenant.MaxGateAge`). In that time a request of a collection route passes
  the tenant check, and its handler answers the 503 with the code
  `<SVC>-INT-001` of the CRUD routes, with the same type and `Retry-After`
  (walkthrough 27, U-503). Thus an alert or a client reads the type
  `service-unavailable` or the status 503, not only the code.
- Each 503 has the one problem type `<error_type_base>service-unavailable`,
  from the command runtime, the query runtime, the tenant check and the
  CRUD routes. Before, a 503 of the command or query runtime or of the
  tenant check had the type of its code, `.../unavailable` or
  `.../undecided`. The codes do not change.
- `http.route` may hold a colon, so a declared command route such as
  `/jobs/{job_id}/status:convert` has its template on the span, the metric
  and the access line (walkthrough 26, L-ROUTE).
- apidiff against v0.196.0: compatible (no change of the exported API).

### Release notes for runtime v0.196.0

- Each line of one process names one `service.instance.id` (core49
  follow-up). Before, the HTTP telemetry of otel-tracing and the runtime of
  the service each made an instance identity, so the access lines and the
  lines of the runtime of one process named two. `otel.NewWithInstance`
  starts the telemetry runtime with the identity that it is given, and
  refuses an identity that is not a UUID v4 in lower case.
  `service.Parts.Instance` gives it to `service.New`; with no value the
  runtime makes an identity of its own, as before. The generated
  `NewService` of rest-crud 3.262.0, rpc-service 1.262.0 and
  browser-service 1.262.0 takes the runtime of otel-tracing and gives the
  runtime of the service its identity.
- apidiff against v0.195.0: compatible (added `otel.NewWithInstance` and
  `service.Parts.Instance`).

### Release notes for runtime v0.195.0

- Each JSON line of the runtime has one form (walkthrough 25, L-1; see
  [Read the logs](operations.md#read-the-logs)): `timestamp` in UTC,
  `severity`, `service.name`, `service.instance.id`, `event.name`,
  `message`, `trace_id` and `span_id`, and `attributes`, each key with the
  prefix `stego.` or a name of the semantic conventions for HTTP and RPC.
  The console of the log provider now writes `service.name`, the instance,
  the trace and the span, and gives each attribute the prefix, such as
  `stego.worker` for `worker`. The probe console puts the fields of a
  built-in event under `attributes` as `stego.<field>` (before, under
  `fields` with no prefix), the fields of a declared observation as
  `stego.field.<field>`, and `stego.tenant`, `stego.principal`,
  `stego.operation` and `stego.value` there too, and gives each line a
  fixed message. A count line holds `stego.dropped`. The log/slog handler
  names the service and the instance (`otel.SlogHandler.SetIdentity`, which
  the start and the migration job call), and each log/slog line of the
  runtime names an event of its own, such as `command.database.unavailable`
  or `lease.release_report.failed` in place of `stego.log`. A line of code
  outside the runtime may name only an event that `otel.GeneratedEvent`
  gives, and only from the generated package that writes it: main or the
  gRPC transport for `service.listening`, the runtime wiring for
  `service.audit_sink.selected`. A line names each key once.
- The probe console closes the windows of its rate limit at a tick, so the
  count line of the dropped lines of a window comes at the end of the
  window also when no later event of its name comes (walkthrough 25, L-2).
- `worker.run.failed` of a consumer run with the cause `relations_pending`
  (`probe.RelationsPendingCause`) is a WARN, as the outbox dispatches the
  message again; each other cause stays ERROR (walkthrough 25, L-3).
- `schema.backfill.throttled` is sent with its reason
  (`probe.BackfillThrottleReasons`). Before, each was dropped and counted.
- OpenTelemetry Go v1.47.0 (the OTLP log exporter v0.23.0), which fixes
  GO-2026-6974: a span or log attribute of U+FFFD runes could pass the limit
  of the attribute value length. The code of otel-tracing 1.22.0 requires
  the same versions.
- apidiff against v0.194.0: compatible (added `otel.SlogHandler.SetIdentity`,
  `otel.GeneratedEvent`, `probe.RelationsPendingCause` and
  `probe.BackfillThrottleReasons`).

### Release notes for runtime v0.194.0

- No change of the code. The tests of the relate job are now named for the
  record of the relate job: ST-SUP-RP10-LC58-T01 and T02 (before,
  ST-SUP-RP10-LC50-T06 and T07), so the sum of the module moves.
- apidiff against v0.193.0: compatible (no change of the exported API).

### Release notes for runtime v0.193.0

- A Provision or a Retire of a tenant (`command.ServeTenant`) whose change
  of the tenant list fails before the COMMIT on a database that cannot
  serve now (`tenant.Unavailable`, or `command.ErrUnavailable`), such as a
  server in recovery that gives SQLSTATE 57P03, answers 503 with the code
  `unavailable` and `Retry-After`, and its outcome row is `failed` with the
  code `unavailable` (walkthrough 24, D-k). Before, it answered 500
  `internal`. An error of the COMMIT itself stays 500, because its outcome
  may not be known. A retry with the same `Idempotency-Key` gives the stored
  answer when the first call committed.
- apidiff against v0.192.0: compatible (no change of the exported API).

### Release notes for runtime v0.192.0

- New `command.ResetAttemptsByID`: the reset of a count of wrong attempts
  for the ID of a row, which the fill does not read. The runtime only checks
  that the row is there, gives the fill no value of it, and decides the
  reset permission and the reset guards on the row, not the read permission
  of the entity. A row that is not there and a deny both give
  `command.ErrNotFound`. So a caller with only the reset permission can
  reset (decision ST-SUP-Q211 (a), walkthrough 24, U-R). The generator of
  command 1.28.0 gives the helper `<Command>Reset<Entity><Field>AttemptsByID`.
  The audit row is that of `ResetAttempts`. A refused reset writes no reset
  row, but the outcome row of the call (`denied`, or `failed` with
  `not_found`) stays.
- The relate step (decision ST-SUP-Q212 (a), walkthrough 24, P2-R2): new
  `command.RelateChange`, `command.NewRelateJob` and `command.RelateJob`, and
  the field `service.Parts.Relate`. The controller mode runs the job
  `relate` at start and each 10 minutes. For each relate change it holds the
  lease `stego.backfill.<change ID>` and stages the tuple of the relation of
  each row through the authz outbox. For a field or a reference relation, it
  first deletes each tuple of the relation on the row, so a former subject
  loses its access. A pass completes only after no process of a release
  before the step reports itself. Each batch writes one audit row
  `backfill-relation`, and each run writes the line `command.relate.pass`.
  See [Give the rows that are there a new relation](upgrade.md#give-the-rows-that-are-there-a-new-relation).
- A start that cannot use SpiceDB fails at the stage `service.start.spicedb`
  with the fault `spicedb.connection` or `spicedb.settings`, the object
  `spicedb`, a fixed remedy and a cause class, such as `unavailable` or
  `not_serving` (walkthrough 24, D-m). Before, the failure record had only
  the stage `component.stego-runtime.constructor[0]`. The error text names
  only the setting, never the endpoint, the key or the text of the cause.
- A start whose migration ledger lacks a migration of the release, or holds
  another digest of one, names the fault `migration.pending` or
  `migration.changed`, the object `migration_ledger`, a fixed remedy and a
  cause class (`ledger_missing`, `ledger_not_granted`,
  `migration_missing` or `digest_changed`) in its failure record
  (walkthrough 24, D-l). Before, the reason was only in a separate log line.
- Not in the runtime, in the same release: `apply` of the CLI
  (cli-application 1.30.0) leaves each secret field of a resource that
  exists out of the write and names it as not compared, so a document with
  a required secret applies again. `--set-secret FIELD` sends a new value
  from a private file, only of a field that the document holds. A command
  of the CLI names the required field that it lacks.
- New constants: `command.RelateCommand`, `command.RelateEvent`, the kinds
  `command.RelateTenant`, `RelateField` and `RelateReference`,
  `service.RelateJobName`, `service.SpiceDBConnectionFault`,
  `service.SpiceDBSettingsFault`, `service.MigrationPendingFault`,
  `service.MigrationChangedFault` and the four `service.MigrationCause...`
  classes.
- apidiff against v0.191.0: compatible (21 additions, no other change).

### Release notes for runtime v0.191.0

- New setting `STEGO_LOG_LEVEL` (`otel.LogLevelSetting`): `debug`, `info`,
  `warn` or `error`, and `info` when it has no value. `otel.ParseLogLevel`
  reads it, and `otel.NewSlogHandlerAt` gives the log/slog handler of a
  level; `service.UseJSONLog` uses it. `probe.Start` and `service.Migrate`
  refuse another value with fixed text. The console writes a built-in
  worker event of the level or higher; the service events are on the
  console at each level (recommendation of ST-SUP-Q210).
- New built-in event `worker.run.completed` (INFO, the field `worker`) for a
  run that committed, from `probe.Worker.RunCompleted`. The ticker and
  `command.ObserveConsumer` send it through `command.CompletedObserver`.
- `command.Runtime.RecordFailure` writes the INFO line `command.refused`
  (`command.RefusedEvent`) for an answer of 400 to 499: the action, the
  resource type, the status, the fixed code and the declared field. It holds
  no tenant, principal, resource ID, request value or error text.
- `service.Migrate` writes the lines `migrate.job.started`,
  `migrate.step.started`, `migrate.step.completed` and
  `migrate.job.completed` (`service.JobStartedEvent` and the others).
- New `otel.Security(ctx)`: the log/slog handler writes a line of INFO or
  higher of a context that it marks at each level of `STEGO_LOG_LEVEL`. The
  runtime marks the lines of the security class: another entry under the ID
  of an audit entry, a stored answer that does not open, a decision that the
  authorization provider could not make, and the seal and re-seal pass
  lines (security review of PR #492, L3).
- New `probe.BuiltinReserve`: an INFO worker event never takes the last 16
  places of the queue of the built-in events, so a burst of
  `worker.run.completed` never drops `worker.run.failed` or a service event
  (security review of PR #492, L1).
- apidiff against v0.190.0: compatible.

### Release notes for runtime v0.190.0

- New field `command.CounterSpec.Reset`: true when a command of the service
  declares the reset of the counter (ST-SUP-RC32-OC24). `Matches` of a value
  of such a counter checks it only when the command decided its own
  permission on the row of the value in the same attempt: on its resource, in
  a locked read or list (`GetForUpdate`, `GetForDelete`), or for a write of
  the row. On any other row it gives `false`, charges nothing and fails the
  call with an internal error that names the counter (ST-SUP-RP10-LC54;
  decision ST-SUP-Q209 (d); the residual
  sec-489c of the second security review of PR #489). Before, a caller who
  held the reset and the permission of a command decided on another row or
  another resource type could read the row with no lock and check it with no
  bound, a reset after each limit. A counter with no `Reset`, as the code of
  a generator before gives it, is held too when a command declares its
  reset: `NewCommand` marks each counter that `CommandSpec.Resets` names. A
  locked read or list counts for its row only once its lock holds, and a
  command on the service-level resource counts for no row, also through an
  effect or a write (security review of PR #491, L1, L2 and I1).
- `command.CommandSpec.ResetGuards` can hold the permissions of commands of
  another resource type that write the entity: the generator of command
  1.26.0 gives them, and the runtime decides each on the row of the reset.
- apidiff against v0.189.0: compatible.

### Release notes for runtime v0.189.0

- In a rolling release, the relay of the release before no longer parks a
  message that only the new release can read (walkthrough 23, P2-R;
  recommendation (a) of ST-SUP-Q208, open for the Product owner). New mark
  `outbox.NotUnderstood`: the worker takes the attempt back, keeps the
  message pending with the wait of an unknown destination, so a worker of
  the new release delivers it in the order of its key, and parks it with the
  cause `not_understood` only when it is older than
  `Destination.NotUnderstoodBound` (one hour by default, at most seven days).
  The relay gives the mark for a tuple of a relation that is not on its allow
  list (`authz-relation-unknown`), a payload of a later version or with a
  field or an operation that it does not know (`authz-payload-newer`), and a
  delete of a retired tenant of a resource type outside
  `RelayConfig.Types` (`authz-type-unknown`). It writes nothing for them.
  The metric `outbox.not_understood` counts them, and the first hold of each
  writes a WARN line `outbox.not_understood`, at most one a minute for each
  destination. The bound of `authz` is one hour (`authz.NotUnderstoodBound`).
  A payload of a later version is held for each operation, also for a
  filtered delete and the delete of a tenant.
- The metric and the log line `outbox.parked` name the fixed cause class
  (`refused`, `not_understood`, `attempts_exhausted`, `lookups_exhausted`,
  `outcome_unknown` or `tenant_not_active`), and the line names the failure
  code.
- The failure record of the migration Job names the fault, the object and
  the remedy of the steps `open`, `authorization_schema`,
  `authorization_schema_again`, `authorization_schema_served` and
  `authorization_schema_read_back` (`service.StepError.FaultClass`, `FaultObject` and `FaultRemedy`), and a
  refused key source of a start names its fault (`authn.Keys*Fault`).
- A unique violation of an index that the entity does not declare names the
  declared fields of its key when the name of the index is
  `<table>_<columns>_key` and each part is a column of the entity, such as
  the index of a unique step of a newer release.
- New `command.Runtime.AwaitRevocationOn`: as `AwaitRevocation`, and it sets
  `Preference-Applied` when a request with `Prefer: wait=N` waited. `Serve`
  calls it.

### Release notes for runtime v0.188.0

- A count of wrong attempts can decay (ST-SUP-RP10-LC54, decisions
  ST-SUP-Q205 (c) and ST-SUP-Q207 (a)). New field
  `command.CounterSpec.UnlockAfter`, zero for no decay, or from
  `command.MinUnlockAfter` (1 minute) to `command.MaxUnlockAfter` (24 hours)
  in whole seconds. The charge counts again from 1 when the last charge of the
  row is the window or longer before on the clock of the database, and changes
  nothing at the limit. New method `command.(*Counter).UnlockAfter`.
- The checks of the windows before, `failures`, never decay: with the checks
  of the window, they count the checks since the last match or new value,
  also those of a pod of a release before. New function `command.FailureCap`: min(10 x limit, 100). At the cap
  the row stays locked until a new value or a reset.
- New function `command.ResetAttempts` and new field
  `command.CommandSpec.Resets`: a command that declares the reset of a field
  sets the counts of a row to 0 when it commits, after a decision of its own
  permission on that row, and writes an audit row with the marker
  `attempts_reset` (`command.AttemptsResetMarker`). It gives only an error.
  `Matches` on that field in that command fails the call. New field
  `command.CommandSpec.ResetGuards`: the permissions of the other commands
  that write the entity; a caller who holds one of them on the row gets
  `ErrDenied`, and the counts stay.
- The migration of the key table adds the nullable columns `charged_at` and
  `failures` to `attempt_counts`, only when the catalog does not hold them.
  The manifest of a release before still holds the table. A charge gives a
  count with no time the time of the charge.
- A charge that waits for a slot counts the waiting charges of all the
  tenants only for the line `command.attempts.pool_saturated` (security review
  of PR #488, L2).
- apidiff against v0.187.0: compatible.

### Release notes for runtime v0.187.0

- `AwaitRevocation`, `AwaitRevocationRPC`, `AwaitWrite` and `AwaitWriteRPC`
  wait for a revocation that any principal of the caller's tenant made, so a
  second user who has the location of a create acts at once on the new row
  (walkthrough 22, P3-A; recommendation (a) of ST-SUP-Q206, open for the
  Product owner). New method `authz.Runtime.WaitInTenant`, which tells
  whether the caller made the write. A read answers `unknown` for a
  revocation of another principal, also after the wait. `WaitFor`, `Status`
  and the status route do not change. A revocation of another tenant is not
  found at once.
- `command.attempts.pool_saturated` comes when a charge of a counted check
  must wait for a slot while the charges hold each shared slot of the pool of
  the charges (ST-SUP-RP10-LC54; walkthrough 22, P1-PS). Before, the line
  could not come: the slots keep the connections in use under the size of
  the pool. The line gives `stego.pool.in_use` (the slots in use),
  `stego.pool.max_open` and `stego.pool.waiting` (the charges that wait), and
  no value and no tenant. A charge that waits only for the limit of its own
  tenant does not write it.
- New function `authz.StatusClass`: the class of a gRPC status code, and for
  a refusal the fixed class of its reason after a period, such as
  `invalid_argument.relationships_exist`. The failure record of the migration
  Job gives it as its cause (ST-SUP-RP14-LC03).

### Release notes for runtime v0.186.0

- A consumer run that fails after a decision denied a row with an empty
  authorization token, whose relations the relay has not written yet, is a
  transient refusal with the outcome `undecided`, the new cause class
  `relations_pending` in `probe.WorkerCauses` and the failure code
  `relations-pending.<n>.<time>` (ST-SUP-RP10-LC17), only when its failure
  comes from that deny. The poison count does not count it, and a declared
  refusal or a deny of the staging principal of such a run does not park the
  message, for at most `command.RelationsPendingAttempts` (10) attempts and
  `command.RelationsPendingAge` (5 minutes); then the attempt is classed as
  before and writes the warn line `command.consumer.relations_pending_past_bound`
  (`command.RelationsPastBoundEvent`). A panic stays a panic, and a run that
  commits does not change. Walkthrough 21: a consuming worker
  failed about one first attempt in three with `fill_error`, as the list of
  an update event did not give the row of its create event.
- `command.NewStruct` refuses a value of more than `command.MaxStructNodes`
  (100,000) values in all, counted at each place that holds a shared map or
  list, before the conversion walks it (ST-SUP-RP10-LC57).

### Release notes for runtime v0.185.0

- The runtime counts each charge of a check of a counted compare-only secret
  that cannot commit, so the call answers 503, in the counter
  `command.attempts.failed` of the meter provider of the service, with the
  unit `{charge}` and the attributes `action`, `entity` and `cause`. It has no
  tenant and no value. The counter counts each failed charge, also when the
  rate limit holds back the log line of the same name (ST-SUP-RP10-LC54,
  security review of PR #482, I4). New field `command.Config.Meter`; with no
  value, the runtime records no metric.
- `kafkainbox.CheckSettings` names the setting of a subscription that it
  cannot read: the topic or the group setting or its `_FILE` form, such as
  `STEGO_KAFKA_CONSUMER_ORDER_CHANGES_TOPIC_FILE`. Before, it named the group
  setting for each such setting (ST-SUP-RP14-LC08, security review of PR #483,
  L1). The new type `kafkaoutbox.SettingError` names the setting of each
  refusal of the Kafka settings; its text does not change.

### Release notes for runtime v0.184.0

- `service.New` gives the log provider of the service to the command runtime
  of its commands and collections too, not only to the runtime of its
  workers and its provisioning. So the lines `command.attempts.failed` and
  `command.attempts.pool_saturated` of a command are JSON lines with
  `stego.*` attributes, and an outcome row that is not written is logged
  (ST-SUP-RP10-LC54; walkthrough 21, U-E).
- New `otel.SlogHandler` and `service.UseJSONLog`: each `log/slog` line of a
  process, such as the lines of the seal and re-seal jobs of the controller
  and the line of a refused step of the migration job, is one JSON line on
  standard error, with the timestamp, the severity, the event name, the
  message and the attributes under `stego.`. The event name comes from the
  attribute `event.name` (`otel.SlogEventKey`), from the message when it is an
  event name, or is `stego.log`. New event names `command.seal.pass`,
  `command.reseal.pass` and `migrate.step.refused`. The generated code calls
  `service.UseJSONLog` first in `NewService` and in `Migrate`.
- A start whose database pool did not open gives the failure record of the
  process its fault class (`database.connection`, `database.settings` or
  `database.runtime_role`), the object `database`, a remedy and a cause class:
  `connection_closed` for a connection that ended in the middle of a message,
  as when the database server restarts, else the class of the SQLSTATE or the
  network, or `invalid_setting`, `refused` or `connection_failed`. New
  `pgconn.ErrRuntimeRole` (walkthrough 21, U-F).

### Release notes for runtime v0.182.0

- The worker mode runs the Kafka inbox of each declared subscription, each in
  its own consumer group and with its own Kafka client (ST-SUP-RP14-LC08,
  decision on ST-SUP-Q204). `service.WorkerParts` has the new field
  `Inboxes`: a function that gives the inbox of each subscription. The field
  `Inbox` is deprecated; the worker mode takes it as one inbox when `Inboxes`
  is nil. The purge timer of the outbox purges the refused records once, and
  the readiness of the worker mode names each inbox that stopped or that fails.
- The inbox of a subscription reads its settings by the name of the
  subscription: the new `kafkainbox.SubscriptionTopicSetting`,
  `SubscriptionGroupSetting`, their `_FILE` forms and
  `SubscriptionInfiniteRetentionSetting` are patterns with `{subscription}`,
  and `kafkainbox.Setting` gives the name of one subscription, such as
  `STEGO_KAFKA_CONSUMER_ORDER_CHANGES_TOPIC`. The new
  `kafkaoutbox.ReadSubscriptionConsumer` takes the subscription. `Settings`
  has the field `Subscription`, and the new `RetentionFitsFor` takes the name
  of the retention setting for its error (ST-SUP-RP01-LC38). The fixed names
  `TopicSetting` and the others, `kafkaoutbox.ReadConsumer` and
  `RetentionFits` stay, deprecated, for the API of the runtime.
- `kafkainbox.ReadSettings` and the new `kafkainbox.CheckSettings` refuse a
  value of a fixed name of `kafka-consumer` before 0.5.0, such as
  `STEGO_KAFKA_CONSUMER_TOPIC`, with an error that names it and the name to
  set. `CheckSettings`, which the start of the worker mode calls, and the new
  `kafkainbox.CheckGroups` also refuse two subscriptions with one consumer
  group, naming the group setting of the second. The start of the worker mode
  stops at the stage `service.start.setting.kafka-consumer.<variable>`.
- The events `kafka.consumer.failed` and `kafka.consumer.start_refused` of an
  inbox have the attribute `subscription`.

### Release notes for runtime v0.181.0

- The charges of the checks of counted compare-only secrets of one tenant use
  at most half of the connections of the pool of the charges at one time, and
  at least one. The charges of all the tenants use at most all but one
  connection, and only a tenant with no charge in flight can take the last
  one. A charge waits for a slot, not for a connection that another tenant
  needs. Before, the checks of one tenant could fill the pool of 4
  connections, and the checks of the other tenants waited up to 5 s and
  answered 503 (ST-SUP-RP10-LC54, security review of PR #481, L1, and of PR
  #482, L1). The runtime writes the warn line `command.attempts.pool_small`
  once for a pool of the charges of fewer than 3 connections or with no
  bound: in `command.New` for `Config.ChargeDB`, and else at the first charge.
- The error line `command.attempts.failed` comes at most once in 10 s for
  each action, entity and cause class, with the new attribute
  `stego.held_back` (`held_back` with no log provider), the count of the lines
  that it held back. Before, each failed charge wrote a line (security review
  of PR #481, I1).
- `sealed.CountedBy` is deprecated and binds nothing: it gives its value with
  no change. A counter binds only with the store key of a runtime, through
  `sealed.CountedByKey`, so code with no store key, such as a fill, cannot
  make a counted value. The function stays, so the API stays compatible
  within v0 (ST-STD-RUNTIME-R03, security review of PR #481, I2).

### Release notes for runtime v0.180.0

- The runtime writes a counted compare-only value that a read gave only into
  its own field and row, in the attempt that read it. A fill that gives it to
  a compare-only field with no limit, or to another row, gets an internal
  error, and the command commits nothing. Thus a fill cannot get the stored
  hash back through a field with no limit, and cannot give the hash a new
  count of 0 in a new row (ST-SUP-RP10-LC54, security review of PR #479, L1).
  New methods `sealed.Compared.IsCounted` and `sealed.Compared.CounterBy`.
- A rerun of a command in the same request does not charge again the checks
  that an earlier attempt charged only for the same stored value. A new PIN
  that a reset wrote between two attempts gets its own charges (security
  review of PR #479, L2).
- The charge of a check waits at most 1 s for a lock, such as behind the reset
  of a command that has not committed; then the command answers 503, and the
  line `command.attempts.failed` has the cause `lock_timeout`. When each
  connection of the pool of the charges is in use, the runtime writes the warn
  line `command.attempts.pool_saturated` through its log provider, with the
  entity and the counts of the pool and no value, at most once in 10 s
  (security review of PR #479, L3). From runtime v0.187.0 it writes the line
  when a charge waits for a slot (see the release notes of v0.187.0).

### Release notes for runtime v0.178.0

- The charge of a check of a counted compare-only secret runs on a small pool
  of its own, of at most 4 connections, apart from the main pool. Before, it
  took a second connection of the main pool, so a full main pool made the
  check wait for 5 s and the command answered 503. New field
  `command.Config.ChargeDB`; with no value, the charges use the audit pool
  (ST-SUP-RP10-LC54, security review of PR #451, L2).
- A rerun of a command in the same request, such as after a conflict, a stale
  prepared statement or a seal switch, does not charge again the checks that an
  earlier attempt charged (security review of PR #451, I1 of the second
  review).
- `sealed.Compared.Stored` and `StoredContext` give the new error
  `sealed.ErrCounted` for a counted stored value, and no hash. The new
  `sealed.Compared.StoredBy`, `sealed.StoreKey` and `sealed.NewStoreKey` give
  the hash only to the runtime that bound the counter with the new
  `sealed.CountedByKey`. `sealed.CountedBy` binds no store key (and binds
  nothing as of runtime v0.181.0), and both keep the counter of a value that
  has one (ST-SUP-RP16-LC03, security review of PR
  #451, L1).
- `lease.SealsText` adds the columns and the default of `stego_schema.seals`
  only when they are not there, so a run again takes no `ACCESS EXCLUSIVE` lock
  on the table (security review of PR #472, I2).

### Release notes for runtime v0.177.0

- The cause of `worker.run.failed` and of the log line
  `command.consumer.run_failed` is `fill_json`, `fill_parse` or
  `fill_canceled` for a fill error whose chain holds an `encoding/json` error,
  a `strconv` `NumError` or a `time` `ParseError`, or `context.Canceled`, and
  `fill_error` for another fill error. The runtime reads the type of the
  error, never its text. The three new classes count for the poison bound as
  `fill_error` does (ST-SUP-RC35-OC06, decision ST-SUP-Q203 (b)). New values
  of `probe.WorkerCauses`. See [A failed run of a consuming
  worker](#a-failed-run-of-a-consuming-worker).
- The failure record of a migration Job step that SpiceDB failed gives the
  cause class of the gRPC status code, such as `unavailable`, never the text
  (ST-SUP-RP14-LC03). New method `service.StepError.CauseClass`, new function
  `authz.CodeClass`. See [When the Job fails](delivery.md#when-the-job-fails).

### Release notes for runtime v0.176.0

- A worker can declare `reads: [Entity]`. Its fill gets a read-only
  repository `<Entity>Reader`, of the new type `command.Reader`, with `Get` and
  `List` only, and values `<Entity>View` with no secret field
  (ST-SUP-RP10-LC53, ST-SUP-RC35-OC19, decision ST-SUP-Q186 (a)). New field
  `command.WorkerSpec.Reads`, new field `command.EntitySpec.ReadOnly`, new
  function `command.ReadRepo` and new field
  `service.WorkerParts.ConsumerReadTables`, which the generated code fills. The
  migration job gives the worker role of a consuming worker only `SELECT` on
  the columns that the view reads.
- A compare-only secret with `attempts: {limit: N}` has a limit of wrong
  checks. The runtime charges each check in its own table `attempt_counts`
  before it checks the value, so the count stays after a refusal and parallel
  checks stop at the limit. A charge that cannot commit answers 503
  (ST-SUP-RP10-LC54, decision ST-SUP-Q185 (a)). New `command.CounterSpec`,
  `command.NewCounter`, `command.CountedAt`, `command.HashCountedOf`,
  `idempotency.AttemptsTable`, `sealed.Counter`, `sealed.CountedBy` and
  `sealed.Compared.IsNew`. See [Limit the wrong
  attempts](fills.md#limit-the-wrong-attempts).
- An entity with `events: {fields: [...]}` puts the declared fields of the row,
  as `data`, and their version, as `data_version`, in each change event
  (ST-SUP-RP10-LC55, decision ST-SUP-Q184 (c)). New fields
  `command.EntitySpec.EventData` and `EventVersion`, and the functions
  `command.EventValue` and `command.JSONValue`. See [The fields of a change
  event](fills.md#the-fields-of-a-change-event).

### Release notes for runtime v0.139.0

- A fill that returns `command.ErrNotFound` answers 404 with the code
  `not_found`, the audit outcome `failed`, and `NotFound` over gRPC
  (ST-SUP-RP10-LC51). The answer is the same for a row that is not there and
  for a row that the caller may not read. A fill that maps the error to a
  declared refusal keeps its refusal. New constant `command.ErrorCodeNotFound`.
- Each other 500 of a fill writes one error line `command.fill.failed` with
  the command and a fixed cause class: `fill_error`, `closed`, `internal`,
  `sealed`, `panic` or `deadline`, unless a line of a failed statement or of
  an internal error already names the cause. The line holds no error text. It
  writes at most one line for each command and cause class in ten seconds,
  with `held_back`.
- Provision relates the tenant resource to the service-level resource of the
  tenant when the schema declares the relation `service` on the type `tenant`,
  and Retire deletes it (ST-SUP-RC27-OC18, ST-SUP-RP10-LC52). New field
  `command.TenantSpec.ServiceRelation`, constant
  `command.TenantServiceRelation`, and field `service.Parts.Relations`, which
  the generated code fills.
- Provision and Retire store a keyed fingerprint and a sealed answer in the
  key table when the service has a key ring, as each other command does
  (ST-SUP-RP16-LC05).
- The start of a service refuses a database whose migration ledger holds
  another digest of a migration of the release, at the stage
  `service.start.migration`, with `service.ErrMigrationChanged`
  (ST-SUP-RP14-LC13). New field `service.Parts.Migrations`, which the
  generated code fills from `MigrationDigests` of postgres-adapter 6.15.0.

### Release notes for runtime v0.136.0

- A command waits for the caller's revocation before it decides
  (ST-SUP-RP10-LC47): `command.Serve` and `command.ServeRPC` read
  `Authz-Revocation-After`, or the metadata `authz-revocation-after`, and wait
  as a read does. New methods `command.Runtime.AwaitRevocation` and
  `command.Runtime.AwaitRevocationRPC`, which the generated CRUD writes call
  before `command.Run`. See [Write a child at once after its
  parent](#write-a-child-at-once-after-its-parent).
- A unique violation of a declared key names the fields of the key
  (ST-SUP-RP10-LC48): `command.OutcomeOf` gives the fields in `Field` and the
  reason `command.ReasonUnique`. New field `command.EntitySpec.Unique`, which the
  generated code fills, and function `command.UniqueKey`.

### Release notes for runtime v0.134.0

- A consumer runs no fill before SpiceDB holds the tuple of its own worker in
  the tenant of the message (ST-SUP-RC35-OC18). A message whose tuple is
  missing goes back to pending with the failure code `worker-tuple-missing`
  and the cause `worker_tuple_missing`, and the poison count does not count
  it. Thus a subscription that a release adds no longer parks its backlog
  before the controller of the release writes the tuple. New field
  `command.Config.WorkerTuples`, constants `command.WorkerTupleMissingCode`
  and `command.HeldTupleAge`, and the class `worker_tuple_missing` in
  `probe.WorkerCauses`. A read of the tuple that fails is undecided, with the
  cause `undecided`. A tuple that stays missing for 15 minutes
  (`command.WorkerTupleAlertAfter`) logs the warn line
  `command.consumer.worker_tuple_missing` with the worker, at most once in
  each 15 minutes.
- The key set reads the refresh age of a key document from its
  `Cache-Control` max-age, from `authn.MinAge` (1 minute) to `authn.MaxAge`
  (5 minutes) (ST-SUP-RP13-LC23). From half the refresh age a known key ID
  starts one load beside the request; at the refresh age it waits for the
  load, so a key that the issuer removed stops within the refresh age. New
  function `authn.RefreshAge`.
- A cursor key ring: `query.Config.ExtraCursorKeys` opens cursors and seals
  none, and the api mode reads the new optional variable
  `STEGO_QUERY_CURSOR_EXTRA_KEY_FILE` (ST-SUP-RP11-LC23). Rotate the key in
  three rollouts: give the new key as the extra key; give the new key as the
  key and the old key as the extra key; after the longest list session,
  remove the extra key. No cursor is refused.
- The tenant check does not run for a request that the main router matches
  to no route: such a request gets 404, or 405, and not 403
  `tenant.not_provisioned` (ST-SUP-RC27-OC14).
- Retire stages, for each tenant-qualified type of the schema, the delete of
  the tuples of the rows of the tenant (ST-SUP-RC27-OC15). The relay deletes
  them by resource ID prefix in parts (`authz.TenantDeleteLimit`, 1000, and
  `authz.TenantDeleteCalls`, 10, in one attempt), with no lock of the floor
  row, raises the floor after each attempt, and logs
  `authz.tenant_tuples.deleted` with the type and the count. New operation
  `authz.OperationDeleteTenant`, function `authz.TenantPrefix`, method
  `authz.Handle.UnrelateTenant` and interface `authz.PrefixDeleter`.
- One problem form (ST-SUP-Q171 (a)): the type of each problem of the command
  runtime, the query runtime, the idempotency check, the tenant check and the
  provisioning routes is `<error_type_base><path>`, where the path is the code
  with `.` and `_` as `-`, such as `tenant-not-provisioned`, or the name of the
  status when there is no code, such as `not-found`. With no
  `error_type_base` the type is `about:blank`. The codes do not change. A
  client that reads the type, not the code, must read the new types. New
  function `authn.ProblemTypeOf`, field `query.Config.ProblemBase` and method
  `query.Runtime.WriteProblem`.
- The tenant list of the operator (ST-SUP-Q172 (a)): `GET <base
  path>/stego/tenants`, when the schema declares `permission list_tenants`
  on the resource type of the provisioning. It pages with `limit` and
  `cursor`, answers `items` and `next`, and writes the audit row
  `list-tenants`. New function `command.ServeTenantList`, method
  `service.Service.TenantList`, function `tenant.Entries` and method
  `authz.Handle.DecideService`. Add `permission list_tenants = operator` to
  the definition of the resource type of the provisioning to serve it.
- Upgrade note: a message that an older runtime counted keeps its attempt
  count, and so its back-off, after the upgrade. The runtime does not reset
  it, because the outbox row holds no runtime version, and a new column would
  need a schema step of every service. The back-off has the bound
  `RetryMax` (5 minutes by default), so the next attempt comes at most 5
  minutes after the upgrade. A failure code of an older form starts the
  poison count at 1. When such a message is parked, resolve it with
  `not_acted` to send it again.

### Release notes for runtime v0.133.0

- Each call of the decision provider has a time limit, 2 seconds by default
  (`authz.DefaultDecisionTimeout`, `authz.Config.DecisionTimeout`). A call
  past it is transient: 503 with `Retry-After`, or `Unavailable` over gRPC.
  New cause `authz.CauseStoreUnavailable` for a revocation floor that the
  database cannot read now.
- New function `tenant.Unavailable`. `command.ErrUnavailable` and the code
  `command.ErrorCodeUnavailable` answer a database that cannot serve now with
  503; `query.ErrorCodeUnavailable` does the same for a query, and
  `query.Transient` also reports such an error. `command.RPCCode` maps 503 to
  `Unavailable`.
- `command.EntitySpec` has the new fields `Check` and `Constraints`, and the
  new helpers `command.MinLength`, `MaxLength`, `OneOf` and `MustPattern`.
  `query.Spec` has the new field `ValidID`, with `query.ValidUUID`.
- A worker's create of a row with no parent is decided on the tenant resource
  with the permission of the worker, and in a consumer also as the staging
  principal (ST-SUP-Q164 (b)). New error `command.ErrNoParent` and function
  `command.NoParentEntity` stay for the API; no call gives the error now. The
  class `create_without_parent` is in `probe.WorkerCauses`.
- `command.ServeRPC` sends the revocation metadata of a write.
  `query.Runtime.AwaitWriteRPC` waits for the revocation of the request
  metadata, which `query.ServeRPC` and `query.ServeStream` call;
  `query.StreamRPC` has the new field `Runtime`. New constants
  `authz.RevocationMetadata`, `RevocationLocationMetadata`,
  `RevocationAfterMetadata` and `PreferMetadata`.
- `command.ServeTenant` answers `Authz-Revocation: pending` for a Provision
  that staged a tuple, and waits with `Prefer: wait=N`.
- `authz.Config.PrincipalWaiters` (default `authz.DefaultPrincipalWaiters`, 4)
  limits the waits of one principal. A wait that the cap ends while the
  revocation is pending logs `authz.revocation.pending_past_cap`.
- The status route and the generated wait code give no internal code when the
  client goes away during a wait.
- New function `service.ReadModeSettings`: only the api mode reads
  `STEGO_QUERY_CURSOR_KEY_FILE`.
- The failure class of the Kafka inbox names the operation that failed:
  `broker:<CODE> (describe-configs)`, `(fetch)` or `(commit)`. New function
  `kafkainbox.ValidateMigration` and the step `kafka_inbox_validate`, which
  validates the CHECK of the refused reasons in a transaction of its own.

### Release notes for runtime v0.132.0

- New function `outbox.NewDeclaredResolver` takes the declared rules of each
  destination (`outbox.Rules`); `outbox.NewResolver` is deprecated. A resolution takes the stricter of the row and the
  declared rules, and a message of a destination that the release does not
  declare answers 409. `service.Parts` has the new field `Destinations`, which
  generated code sets. New functions `authz.Rules`, `auditoutbox.Rules` and
  `kafkaoutbox.Rules`.
- The Kafka inbox reads the tenant again in the transaction of each record,
  under the lock of the tenant list (new function `tenant.HoldList`), so a
  record of a tenant that a Retire retired after the lookup is refused as
  `retired-tenant`. `kafkainbox.Config` and `service.InboxEnv` have the new
  field `TenantSchema`. The step `kafka_inbox` grants the worker role SELECT
  on the tenant list.
- The console of the log provider keeps a rate-limit budget of its own for
  the lines of severity ERROR and FATAL. The probe console holds the built-in
  worker events, such as `worker.run.failed`, to the same rate limit.
- `authz.RelayConfig` has the new field `Relations`, the allow list of the
  relations that the relay writes; `NewRelay` refuses no list. Generated code
  sets it from the authorization schema.
- An attempt of the Kafka destination that no broker answers logs
  `kafka.delivery_failed` with the class `broker-unavailable`. After 5 such
  attempts in a row, `/readyz/modes` of the worker mode answers 503 with
  `the destination kafka fails: broker-unavailable`. `outbox.Destination` has
  the new field `Failing`, and `outbox.Worker` the new function `Failing`.
- A Retire deletes the tuples of the admin relation of the tenant.
- The migration of the refused records of the Kafka inbox replaces the CHECK
  of the reasons when the list of reasons changes.
- New function `pgtest.ReapNetwork` (test support).

### Release notes for runtime v0.131.0

- The log provider of the telemetry runtime writes each record at the level
  warn or higher as one JSON line on standard output, with or without an
  OTLP endpoint (ST-SUP-RP03-LC16). `otel.Runtime.LoggerProvider` is no longer
  nil without a collector. New functions `ConsoleDropped` and
  `ConsoleFailures`.
- New parked-message routes of the api mode (ST-SUP-RP14-LC09,
  ST-SUP-RP14-LC10): `service.ParkedRoutes`, `Service.RegisterParked`,
  `outbox.Resolver`, `outbox.Queue.Parked`, `outbox.ErrRefusedOutcome`,
  `authz.Runtime.StateHook`, `query.KeyCursor` and `query.Cursor.Key`.
- New function `command.Snapshot`: the generated contract package takes a
  copy of each declared list when it starts, and the handle refuses a list
  that a fill changed after that.
- `command.ListValue` has the new field `KeyOf` (`command.KeyUUID`), and `command.Reference`
  the new field `Check`. Generated code sets them; code that does not set them
  needs no change.
- The Kafka inbox reads the retention and the cleanup policy of its topic
  again each minute, refuses a topic with no cleanup policy and a record whose
  key names another row than its payload.
- A worker can create a row that has a reference: the authorization
  migration gives the worker role the same grants as the runtime role on the
  revocation floor and records. A refused statement of the authorization
  handle keeps its SQLSTATE, so a missing grant parks a consumed message
  (cause `not_granted`) and does not retry it without end.
- A provision of a retired tenant ID answers 409 with the code
  `tenant.retired`; a provision of an active ID keeps `tenant.provisioned`.
  New error `tenant.ErrRetired` and code `command.ErrorCodeRetired`.
- The problem types `idempotency-key-missing`, `idempotency-key-in-progress`
  and `idempotency-key-reused` of a command sit under the `error_type_base`
  of the service. `command.Config` has the new field `ProblemBase`.
- The readiness of the worker mode names the stage of a stopped Kafka inbox,
  such as `the component inbox-order-changes stopped at the stage
  kafka-consumer.retention`.

### Release notes for runtime v0.130.0

- New package `outbox/kafkainbox`: the Kafka inbox of a subscription
  (ST-SUP-RP01-LC35 to ST-SUP-RP01-LC38). New functions
  `outbox.Queue.Receive`, `outbox.Worker.AddPurge`, `outbox.Worker.Retention`,
  `kafkaoutbox.Connection` and `kafkaoutbox.ReadConsumer`. `service.WorkerParts` has the new field
  `Inbox`, and `service.Migration` has the new field `Inbox` with the step
  `kafka_inbox`. Code that does not set them needs no change.

### Release notes for runtime v0.127.0

- A command fill gives no SQL text. Before v0.127.0, a command fill that read
  a set of rows gave its own SQL text in `command.ListSpec` and made its list
  with `command.NewList`. That SQL named the columns of the entity, so the
  first schema change broke it with 500 `internal` (walkthrough 7, B1). Now
  every handle takes only the lists that its declaration declares
  (ST-SUP-RP10-LC38). The fill still compiles, but each call that uses its own
  list fails with this error:

  ```text
  command: internal error: the command place-order reads the list of-order of
  Line, which its declaration does not declare: since runtime v0.127.0 a fill
  gives no SQL text, so declare the list under lists: of the command and use
  the generated list of the command contract (ST-SUP-RP10-LC38)
  ```

  To move a fill, write the `WHERE` terms of its `Read` statement as `filter`
  terms under `lists:` of the command. Write a term whose value came from the
  fill as `param:`. Run `stego apply`. Then remove the `command.ListSpec` and
  the `command.NewList` call from the fill, and call the generated
  `<Command><List>With` function in place of the filter values.
- A list term can give a parameter (`param:`), for a command and for a worker.
- A list of a child entity takes its decided parent row (`parent: true`), and
  a parameter of a reference is checked with the key check of the entity.
- The generated upsert of a collection finds its row through a generated list.
- A failed statement writes one log line with its cause class and SQLSTATE
  class (see "A failed statement").
### Release notes for runtime v0.126.0

- A reference can be held within a field (ST-SUP-RP10-LC37). `Reference` has
  the new fields `Field`, `Within` and `Key`, and `EntitySpec` has `Within`
  and `Referrers`. Generated code sets them; code that builds an `EntitySpec`
  by hand needs no change while no reference declares `within`.
- A foreign key violation of a composite key of `within` is `ErrInvalid` that
  names the reference, not an internal error.

### Release notes for runtime v0.125.0

- A worker fill gives no SQL text. Before v0.125.0, a worker fill gave its
  own SQL text in `command.ListSpec` and made its list with `command.NewList`.
  That SQL named the columns of the entity, so each added column broke it.
  Now the handle of a worker takes only the lists that its declaration
  declares (ST-SUP-RP10-LC38). The fill still compiles, but each run that
  uses its own list rolls back with this error:

  ```text
  command: internal error: the worker low-stock-scan reads the list low of
  StockItem, which its declaration does not declare: since runtime v0.125.0 a
  worker fill gives no SQL text, so declare the list under lists: of the
  worker and use the generated list of the worker contract (ST-SUP-RP10-LC38)
  ```

  To move a fill, write the `WHERE` terms of its `Read` statement as `filter`
  terms under `lists:` of the worker, and add `lock: true` when the fill used
  `Lock`. Run `stego apply`. Then remove the `command.ListSpec` and the
  `command.NewList` call from the fill, use the generated list, and remove the
  filter values from the `List` and `ListForUpdate` calls.
- The outbox worker gives each destination claim slots of its own, so a slow
  or refused destination does not delay another destination. It runs
  `Concurrency` slots, or one slot for each destination when there are more
  destinations. A destination that asks for more with `Destination.Slots`, as
  the authz relay does, gets extra slots only for the connections that the pool
  still has free. Each slot holds one database connection, so
  `outbox.Worker.Run` refuses a pool that holds fewer connections than the
  slots plus 2, the extra slots not counted. The worker mode of a generated service sets its pool to this
  size. A program that builds its own outbox worker must give its pool at least
  that many connections.

## Declare an observation

An observation is the only correct path for a fill to emit a log line or a
domain signal.

<!-- excerpt -->
```yaml
observations:
  - name: low_stock
    kind: event
    severity: warn
    fields:
      - {name: level, type: "enum(low | empty)"}
      - {name: free, type: "measure(1, 0..1000000)"}
    emitted_by: [low-stock-scan]
```

| Key | What it is |
|---|---|
| `name` | The name, in lower snake case. Each signal has the name `domain.<name>`. |
| `kind` | `event`, `counter` or `histogram`. |
| `severity` | `debug`, `info`, `warn` or `error`. |
| `fields` | Up to eight fields, each with a name in lower snake case and a type. Optional. |
| `value` | For a histogram only: the number that each emission records, as `name: unit`, such as `wait: ms`. |
| `emitted_by` | The commands, queries and workers whose fills can emit it, and the slot bindings as `collection.slot`. |
| `counts` | `attempt` or `committed`. The default is `attempt`. |

The type of a field is one of these:

- `enum(a | b)`: one to 32 values in lower snake case.
- `bool`.
- `measure(<unit>, <min>..<max>)`: a whole number in a range. The unit is
  `s`, `ms`, `By` or `1`.
- `Entity.field`: a field of a declared entity. At this time a worker cannot
  use this type: validate refuses it with `the entity StockItem needs exactly
  one Go model provider, and has 0`.

Validate refuses free text, a plain `int` and all other types.

The probe of each operation in `emitted_by` has one method for each
observation. The fill calls it through the handle:

```go
h.Probe().LowStock("low", free)
```

The arguments are the fields, in the order of the declaration. A fill imports
only its slot contract, so it cannot import the package `out/probes`, which
holds the enum type `LowStockLevel`. Give an enum value as a string constant,
such as `"low"` or `"empty"`.

## The fill workflow

Do these steps for each command, query and worker. The example is the command
`place-order`. For a query, give the slot `query.query`. For a worker, give
the slot `worker.worker`.

1. Declare the command in `service.yaml`, and add its messages to the proto
   file. For a worker, add the schema relations. Then run:

   ```bash
   stego validate
   ```

   Validate names each fill that is missing and its slot, such as `write the
   fill of the slot command.command there`.

2. Make the fill. You can do this before the first apply, because the
   contract need not exist yet:

   ```bash
   stego fill create place-order --slot command.command
   ```

   The output is:

   ```text
   Created fill "place-order" of the command place-order for slot "command.command"
     fills/place-order/fill.yaml
     fills/place-order/fill.go
     fills/place-order/fill_test.go
   Run stego apply to write the contract of the fill, and stego deps to resolve its modules; then write the fill.
   Until it is written, the fill returns ErrNotImplemented.
   ```

   The new fill exports `New`, or `Fill` for a query, and returns
   `ErrNotImplemented`. Its test passes while the fill refuses each call. When
   you write the fill, the test fails and tells you to replace it with the
   tests of what the fill does. Fill create refuses a fill that no command, query or worker
   of `service.yaml` names, and a fill that exists.

3. Write the fill in `fills/place-order/fill.go`, and write its tests. Then
   test the fill and sign its evidence with your own key:

   ```bash
   stego test
   stego fill sign place-order
   stego fill status
   ```

   `stego test` tests the fill against the contract that apply plans to write,
   so you can do this before the first apply. The project's files do not
   change. When a fill records no evidence, `stego test` names it and exits
   non-zero. `stego fill status` shows the fill as `qualified`.

4. Generate the contract, resolve the dependencies and build:

   ```bash
   stego apply
   stego deps
   go build -o service ./out
   ```

   Plan and apply refuse a fill of a command, query or worker that is not
   qualified, and name it and what to run. `stego validate` gives only a
   warning for a fill that has no evidence or no sign-off, such as
   `fill "place-order" is untested ...; run stego test, then stego fill sign
   place-order; plan, apply and build refuse the fill until then`. A fill folder that holds only
   `fill.yaml` does not stop apply: apply writes the contract, then names the
   fill to write.

The file `fill.yaml` names the fill and its slot, and no collection: the
command, query or worker that names the fill is its binding.

```yaml
kind: fill
name: place-order
implements: command.command
```

The slot of a command fill is `command.command`, of a query fill
`query.query`, and of a worker fill `worker.worker`.

### Qualification of these fills

These fills ship in the service with write access to the entities in
`writes`, so they are qualified as each slot fill is (decision ST-EXT-Q30).
The contract digest of such a fill covers the part of the generated package
(`out/commands`, `out/queries` or `out/workers`) that the fill compiles
against: the declarations of its own command, query or worker, and the
declarations that the fill uses. A change to the fill, or to that part, makes
the fill stale: run `stego test`, then `stego fill sign <name>` again. A new or
changed command does not make the other command fills stale, unless it changes
a declaration that they use.

`stego deps` and `stego build` refuse such a fill that is not qualified, as
plan and apply do. `stego build` also compares the contract digest of the
evidence with the contract that the source revision holds. `stego test` passes
only `-v`, `-race`, `-count` (1 or more), `-timeout` and `-failfast` to
`go test`, and records evidence only when at least one test of the fill ran
and passed.

Upgrade: a project whose fills of commands, queries or workers have no
signed evidence is refused at plan. Run `stego test`, then
`stego fill sign <name>` for each fill that plan names. `stego fill sign` keeps a
sign-off that already covers the current evidence with a key that `SIGNERS`
lists, and writes nothing; give `--force` to sign it again with your key. When
your key is not in `SIGNERS`, `stego fill sign` warns and names the fingerprint
to list; the fill stays not qualified until a listed key signs.
