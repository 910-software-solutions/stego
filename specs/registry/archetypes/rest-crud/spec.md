# rest-crud Archetype Specification

> This prose describes the archetype at version 3.0.0. The archetype and its components are now specified in the
> Lathe records under `data/` (ST-SUP), which win over this page. Since ST-SUP-RC20-OC39 the runtime data path is
> the only data path: postgres-adapter emits the tables as SQL and the migration ledger, the generated commands and
> queries carry all data access, and the GORM store and the tsl-search component are removed.

The `rest-crud` archetype generates REST API services with PostgreSQL storage, JWT authentication, OpenTelemetry tracing, and health checks.

## Archetype Definition

```yaml
kind: archetype
name: rest-crud
language: go
version: 3.0.0

components:
  - rest-api
  - postgres-adapter
  - otel-tracing
  - health-check

default_auth: jwt-auth

conventions:
  layout: flat
  error_handling: problem-details-rfc
  response_format: envelope
  request_validation: openapi-schema
  logging: structured-json
  test_pattern: table-driven
  cors: enabled

compatible_mixins:
  - event-publisher
  - async-worker

bindings:
  storage-adapter: postgres-adapter
  auth-provider: jwt-auth
```

## Entity Type System

Types and constraints are essential complexity -- they describe what the data IS, not how it's stored or validated. They belong in the IR. The component decides HOW to enforce them (SQL constraints, middleware, ORM annotations).

Primitive types (aligned with protobuf): `string`, `int32`, `int64`, `float`, `double`, `bool`, `bytes`, `timestamp`.

Stego-specific types: `enum`, `ref`, `jsonb`.

Constraint attributes (finite set, not extensible):
- `min_length`, `max_length`, `pattern` (strings)
- `min`, `max` (numerics)
- `unique`, `unique_composite: [field1, field2]`
- `optional`, `default`
- `values: [a, b, c]` (enums)
- `computed: true, filled_by: <fill>` (derived fields)

```yaml
fields:
  - { name: email, type: string, max_length: 255, unique: true }
  - { name: name, type: string, min_length: 3, max_length: 53, pattern: "^[a-z0-9]" }
  - { name: role, type: enum, values: [admin, member] }
  - { name: org_id, type: ref, to: Organization }
  - { name: metadata, type: jsonb, optional: true }
  - { name: status, type: jsonb, computed: true, filled_by: status-aggregator }
```

If a constraint can't be expressed with these attributes, it becomes a fill -- that's the boundary between "what the data is" and "domain logic."

## Collections & Operations

**Operations** include `create`, `read`, `update`, `delete`, `list`, `upsert`, and `patch`. Upsert supports natural-key conflict resolution and optimistic concurrency:
```yaml
collections:
  cluster-statuses:
    entity: AdapterStatus
    scope: { resource_id: Cluster }
    implicit: { resource_type: "Cluster" }
    operations: [list, upsert]
    upsert_key: [resource_type, resource_id, adapter]
    concurrency: optimistic    # only update if generation is newer
```

**Scoped collections** generate nested routing. The `scope` field maps entity fields to parent entities. The compiler derives the URL path and generates the parent chain check at each level (ST-SUP-RC20-OC24): the handler decides a permission only on the deepest resource that the path names (the row for read, update, patch and delete; the parent for list, create and upsert), and checks each ancestor above it for existence in the tenant and for its link to the ancestor above it, with no permission decision. A missing, wrong or denied path gives the same 404. A rule that an ancestor must also allow access is written in the SpiceDB schema as an intersection, such as `permission view = viewer & parent->view`:
```yaml
collections:
  clusters:
    entity: Cluster
    operations: [create, read, list]
    # path derived: /clusters

  cluster-nodepools:
    entity: NodePool
    scope: { cluster_id: Cluster }
    operations: [create, read, list]
    # path derived: /clusters/{cluster_id}/nodepools

  all-nodepools:
    entity: NodePool
    operations: [list]
    # path derived: /nodepools

  cluster-statuses:
    entity: AdapterStatus
    scope: { resource_id: Cluster }
    implicit: { resource_type: "Cluster" }
    operations: [list, upsert]
    upsert_key: [resource_type, resource_id, adapter]
    # path derived: /clusters/{cluster_id}/adapterstatuses

  nodepool-statuses:
    entity: AdapterStatus
    scope: { resource_id: NodePool }
    implicit: { resource_type: "NodePool" }
    operations: [list, upsert]
    upsert_key: [resource_type, resource_id, adapter]
    # path derived: /clusters/{cluster_id}/nodepools/{nodepool_id}/adapterstatuses
```

Multiple collections referencing the same entity is the normal case. Each collection generates its own handler, routes, and wiring. The entity struct and storage are shared.

### Implicit Fields

`implicit` declares field values that are determined by the collection, not by the client. The keys must be fields on the entity. The values are string literals.

The generated handler uses implicit fields in two ways:

1. **On create/upsert**: injects the implicit values into the entity before persisting. The client does not send these fields; if present in the request body, they are overwritten.
2. **On list**: adds the implicit values as WHERE clause filters, so the collection only returns rows matching its implicit context.

This supports the polymorphic association pattern -- a shared table (`adapter_statuses`) serving multiple URL paths, with a discriminator column (`resource_type`) that identifies which parent kind owns each row. The client interacts with `/clusters/{id}/adapterstatuses` and the handler transparently manages the discriminator.

**Scope with polymorphic fields:** When an entity uses a polymorphic ID pattern (one `resource_id` field that can reference different parent entity types), the scope field is declared as `type: string` rather than `type: ref`. The scope value still names the parent entity (for path derivation and parent existence verification), but the generator must not require the scope field to be a `ref` type. The `implicit` discriminator field (e.g. `resource_type`) tells the handler which parent kind this collection serves.

```yaml
entities:
  - name: AdapterStatus
    fields:
      - { name: resource_type, type: string }   # discriminator, NOT a ref
      - { name: resource_id, type: string }      # polymorphic ID, NOT a ref
      - { name: adapter, type: string }
      # ...

collections:
  cluster-statuses:
    entity: AdapterStatus
    scope: { resource_id: Cluster }              # resource_id is string, not ref
    implicit: { resource_type: "Cluster" }       # handler sets discriminator
    operations: [list, upsert]
    upsert_key: [resource_type, resource_id, adapter]

  nodepool-statuses:
    entity: AdapterStatus
    scope: { resource_id: NodePool }
    implicit: { resource_type: "NodePool" }
    operations: [list, upsert]
    upsert_key: [resource_type, resource_id, adapter]
```

Other uses: multi-tenant tables (`implicit: { tenant: "acme" }`), event sources (`implicit: { source: "api" }`), content type discriminators (`implicit: { attachable_type: "Issue" }`).

**Patch (partial update)** is distinct from update (full replace). When a collection includes `patch` in its operations, it must also declare `patchable` -- the list of fields that can be partially updated:
```yaml
collections:
  clusters:
    entity: Cluster
    operations: [create, read, list, patch]
    patchable: [spec, labels]
```

The generator produces a patch request struct with pointer fields for only the listed fields (`*string`, `*int32`, `*json.RawMessage`, etc.). A get-then-merge handler fetches the existing record, applies non-nil fields from the patch request, and saves. `patchable` fields must exist on the entity and must not be computed or ref fields. `patch` requires `patchable` and vice versa (bidirectional dependency).

## Base Path

The service declaration includes a `base_path` that is prepended to all collection-derived paths:

```yaml
kind: service
name: hyperfleet-api
archetype: rest-crud
base_path: /api/hyperfleet/v1
```

Collection paths are relative to `base_path`. A collection `clusters` with `entity: Cluster` derives the relative path `/clusters`; the full URL becomes `/api/hyperfleet/v1/clusters`. A scoped collection with `scope: { cluster_id: Cluster }` derives `/clusters/{cluster_id}/nodepools`; the full URL becomes `/api/hyperfleet/v1/clusters/{cluster_id}/nodepools`.

When `path_prefix` is set on a collection, it is also relative to `base_path`.

The last segment of `base_path` is `/v` and the number of the major version of the API. A service with a collection, or with a command or query that has a `route`, must have it (ST-DECL-INV129). With no number, a later major version would have no address beside this one.

`base_path` is a literal ASCII prefix. Use nonempty path segments with letters,
digits, `-`, `.`, `_`, and `~`. Do not use `.` or `..` segments, a trailing slash,
encoded characters, query, fragment, or route parameters. A service with no HTTP
routes can omit the prefix; `/` is not a prefix. The [base-path contract](../../../http-base-path.md)
defines validation and its regression checks.

## Response Format

When `response_format: envelope` is set in the archetype conventions, the `rest-api` component wraps all responses:

**Single resource responses** include `id`, `kind`, and `href` metadata:
```json
{
  "id": "abc123",
  "kind": "Cluster",
  "href": "/api/hyperfleet/v1/clusters/abc123",
  "name": "my-cluster",
  "spec": {}
}
```

- `id` -- auto-generated UUID v7 (time-ordered), assigned on create. The generator must use `uuid.NewV7()` (not `uuid.New()` which produces v4).
- `kind` -- derived from entity name
- `href` -- `base_path` + collection path + `id`

**List responses** wrap items in a pagination envelope:
```json
{
  "kind": "ClusterList",
  "page": 1,
  "size": 10,
  "total": 42,
  "items": [...]
}
```

**List query parameters** (following the rh-trex pattern):
- `page` -- 1-indexed page number (default: 1)
- `pageSize` -- items per page (default: 100, max: 65500)
- `orderBy` -- comma-separated, each entry is `field_name` or `field_name asc|desc` (default direction: asc). When omitted, the default sort is `created_time desc` (newest first).
- `order` -- sort direction override: `asc` or `desc` (applied to `orderBy` field)
- `search` -- conditions `field = value` joined by `and`; `field ^= 'text'` matches the start of a public string field in the search in any case, and a `%` or `_` of the text matches only itself (decision ST-SUP-Q244)
- `fields` -- sparse fieldset selection, comma-separated field names (`id` is always included even if not listed)

**List response fields:**
- `kind` -- entity name + "List" (e.g. "ClusterList")
- `page` -- the requested page number
- `size` -- the actual number of items returned (may be less than requested on the last page)
- `total` -- total count of matching records across all pages
- `items` -- array of presented entities

**Pagination mechanics:**
- Count total matching records first (`SELECT COUNT(*)`)
- Fetch page via `OFFSET (page-1)*pageSize LIMIT pageSize`
- `orderBy` field names are validated against entity fields; invalid fields are rejected with 400
- SQL injection prevented by field name validation + hardcoded direction strings (only `asc` or `desc`)
- `pageSize` capped at 65500 (PostgreSQL parameter limit); values above are silently clamped

The `rest-api` component generates:
- A presenter function per entity that adds `id`, `kind`, `href` to the response
- List handlers that parse and validate pagination query parameters
- The storage interface gains a `ListOptions` parameter for pagination and ordering

When `response_format` is not set or set to `bare`, entities are returned as plain JSON without wrapping or pagination.

**Computed/derived fields** are read-only fields populated by a fill, never written via the API:
```yaml
entities:
  - name: Cluster
    fields:
      - { name: name, type: string, unique: true }
      - { name: spec, type: jsonb }
      - { name: status_conditions, type: jsonb, computed: true, filled_by: status-aggregator }
```

## Slot/Fill Contract

Slots are defined as protobuf service definitions. Each component owns its own slot protos (no sharing between components -- duplication is cheaper than coupling). Fills implement the generated interface in the target language.

Common stable types (Identity, SlotResult) live in a shared `stego.common` proto package. The bar for inclusion is very high.

```protobuf
// registry/components/rest-api/slots/before_create.proto
syntax = "proto3";
package stego.components.rest_api.slots;
import "stego/common/types.proto";

service BeforeCreate {
  rpc Evaluate(BeforeCreateRequest) returns (stego.common.SlotResult);
}

message BeforeCreateRequest {
  stego.common.CreateRequest input = 1;
  stego.common.Identity caller = 2;
}
```

**Short-circuit chains** allow a step to halt the pipeline and return a result early. The slot proto includes a `halt` field:
```yaml
slots:
  - collection: cluster-statuses
    slot: before_upsert
    chain:
      - validate-mandatory-conditions    # can halt with 400
      - discard-stale-generation         # can halt with 204 (no-op)
    short_circuit: true                  # enables halt semantics
  - collection: cluster-statuses
    slot: after_upsert
    chain:
      - aggregate-resource-status
```
```protobuf
message SlotResult {
  bool ok = 1;
  string error_message = 2;
  bool halt = 3;           // stop the chain, return this result
  int32 status_code = 4;   // HTTP status for the halted response
}
```

### Lifecycle Slots

The `rest-api` component defines lifecycle slots for each mutation operation. Each slot fires at a specific point in the request lifecycle. All default to `passthrough` (no-op) -- a service only binds the ones it needs.

**Before slots** run before the database operation. They receive the parsed input and the caller's identity. They can reject the request by returning `ok: false` with an error message and HTTP status code. Use cases: enforce business rules, check quotas, validate cross-field constraints, transform input.

| Slot | Fires | Input | Use cases |
|------|-------|-------|-----------|
| `before_create` | Before INSERT | Entity fields + caller | Set defaults, enforce naming rules, check quotas |
| `before_upsert` | Before INSERT/UPDATE | Entity fields + caller | Reject stale data, validate conditions |
| `before_patch` | Before partial update | Patch fields + existing entity + caller | Enforce field-level permissions |
| `before_delete` | Before soft delete | Entity ID + caller | Check dependencies, prevent deletion of active resources |

**After slots** run after the database operation succeeds but before the HTTP response is sent. They receive the persisted entity. They cannot reject the request (the mutation is committed). Use cases: recompute derived fields, trigger side effects, send notifications.

| Slot | Fires | Input | Use cases |
|------|-------|-------|-----------|
| `after_create` | After INSERT | Persisted entity + caller | Send notifications, initialize related resources |
| `after_upsert` | After INSERT/UPDATE | Persisted entity + caller | Aggregate status, recompute computed fields |
| `after_patch` | After partial update | Updated entity + caller | Increment generation, recompute computed fields |
| `after_delete` | After soft delete | Deleted entity ID + caller | Cleanup related resources, revoke access |

**General slots** are not tied to a specific operation:

| Slot | Fires | Input | Use cases |
|------|-------|-------|-----------|
| `validate` | Before any mutation | Entity fields | Cross-field validation (e.g. start_date < end_date) |

Slots are bound per-collection in the service declaration. The same slot can have different fills on different collections:

```yaml
slots:
  # Validate adapter status conditions before persisting
  - slot: before_upsert
    collection: cluster-statuses
    chain: [validate-conditions, reject-stale-generation]
    short_circuit: true

  # Recompute cluster status after adapter reports
  - slot: after_upsert
    collection: cluster-statuses
    chain: [aggregate-cluster-status]

  # Increment generation on spec change
  - slot: after_patch
    collection: clusters
    chain: [increment-generation]
```

Each fill is a Go function in the `fills/` directory that implements the generated slot interface. The compiler generates the interface from the slot's proto definition and wires the fill into the handler via constructor injection in `main.go`.

## Components

### rest-api

Generates HTTP handlers (one per collection), route registration, OpenAPI spec, and a Storage interface.

```yaml
kind: component
name: rest-api
version: 3.0.0
output_namespace: internal/api

requires:
  - auth-provider
  - storage-adapter

provides:
  - http-server
  - openapi-spec

slots:
  - name: before_create
    proto: stego.components.rest_api.slots.BeforeCreate
    default: passthrough
  - name: before_upsert
    proto: stego.components.rest_api.slots.BeforeUpsert
    default: passthrough
  - name: before_patch
    proto: stego.components.rest_api.slots.BeforePatch
    default: passthrough
  - name: before_delete
    proto: stego.components.rest_api.slots.BeforeDelete
    default: passthrough
  - name: after_create
    proto: stego.components.rest_api.slots.AfterCreate
    default: passthrough
  - name: after_upsert
    proto: stego.components.rest_api.slots.AfterUpsert
    default: passthrough
  - name: after_patch
    proto: stego.components.rest_api.slots.AfterPatch
    default: passthrough
  - name: after_delete
    proto: stego.components.rest_api.slots.AfterDelete
    default: passthrough
  - name: validate
    proto: stego.components.rest_api.slots.Validate
    default: passthrough
```

### postgres-adapter

Emits the tables of the declaration as one SQL migration, `001_initial`, the migration ledger that applies each
migration once, the row-level security of pooled tenancy, and the database opener with verified TLS. It emits no
model structs, no store and no DAO: the generated commands and queries on the runtime library carry all data access
(ST-SUP-RC01-OC41).

## Server-Managed Fields and Request Schemas

Not all entity fields belong in API request bodies. The `rest-api` component must generate separate OpenAPI schemas for create and update requests that exclude **server-managed fields** -- fields whose values are assigned or derived by the server, not provided by the client.

A field is server-managed if any of the following apply:

1. **`computed: true`** -- filled by a slot, never client-written
2. **`type: timestamp`** -- server-assigned timestamps (`created_time`, `updated_time`, etc.)
3. **`value_from`** -- the subject ID of the caller: `caller_id` for the caller of the create, `last_caller_id` for the caller of the latest write
4. **Named `generation`** -- server-managed version counter, incremented on mutation

The `id` field (from `Meta`) is always server-assigned and excluded from all request schemas.

**Generated OpenAPI schemas per entity:**

| Schema | Used by | Includes | Excludes |
|--------|---------|----------|----------|
| `{Entity}` | GET responses | All fields + `id`, `kind`, `href` envelope | Nothing |
| `{Entity}CreateRequest` | POST request body | Client-provided fields only | Server-managed fields, `id` |
| `{Entity}PatchRequest` | PATCH request body | `patchable` fields as optional | Everything else |

Example for the `Cluster` entity:

```yaml
# Entity fields from service.yaml
fields:
  - { name: name, type: string, unique: true }
  - { name: spec, type: jsonb }
  - { name: labels, type: jsonb, optional: true }
  - { name: status, type: jsonb, computed: true, filled_by: status-aggregator }
  - { name: generation, type: int32, default: 1 }
  - { name: created_by, type: string, value_from: caller_id }
  - { name: updated_by, type: string, value_from: last_caller_id }
  - { name: created_time, type: timestamp }
  - { name: updated_time, type: timestamp }
```

Generated `ClusterCreateRequest` schema includes only: `name` (required), `spec` (required), `labels` (optional). The remaining fields are server-managed.

The create handler must populate server-managed fields before persisting:
- `id` -- generate UUID v7
- each field with `value_from` -- the subject ID of the verified caller, the permanent ID of the account that the audit holds as the actor. No handler reads the e-mail address of a caller, and no handler fills a field because of its name (ST-STD-TXN-R20).
- `created_time`, `updated_time` -- set to `time.Now()`
- `generation` -- use the declared `default` value (e.g. `1`)
- `computed` fields -- leave nil/zero; filled asynchronously by their declared fill

The `kind` field in the request body (if present) is validated against the entity name but is not persisted -- it is a client-side type assertion. If absent, the server does not reject the request. If present and wrong, the server returns 400.

The patch handler must update server-managed fields:
- each field with `value_from: last_caller_id` -- the subject ID of the verified caller
- `updated_time` -- set to `time.Now()`
- `generation` -- increment by 1. This is a generator-level concern, not a fill. The generation field tracks the version of the customer's intent; every spec mutation must bump it so adapters can detect which version they're processing.

### jwt-auth

Generates JWT middleware with configurable header and claim extraction.

```yaml
kind: component
name: jwt-auth
version: 1.0.0
output_namespace: internal/auth

requires: []
provides:
  - auth-provider

slots: []
```

## Error Handling (RFC 9457)

The archetype convention `error_handling: problem-details-rfc` directs the `rest-api` component to generate RFC 9457 Problem Details error responses.

**Error response format:**
```json
{
  "type": "https://api.hyperfleet.io/errors/not-found",
  "title": "Not Found",
  "status": 404,
  "detail": "Cluster with id 'abc123' not found",
  "code": "HYPERFLEET-NTF-001",
  "instance": "/api/hyperfleet/v1/clusters/abc123",
  "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
  "timestamp": "2026-04-09T12:00:00Z"
}
```

- Content-Type: `application/problem+json`
- `type` -- error category URI (identifier, not necessarily dereferenceable)
- `title` -- human-readable error category
- `status` -- HTTP status code
- `detail` -- context-specific error description
- `code` -- structured error code: `{SERVICE_PREFIX}-{CATEGORY}-{NUMBER}`
- `instance` -- the request path that caused the error
- `trace_id` -- OpenTelemetry trace ID when available
- `timestamp` -- UTC timestamp of the error

**Service declaration configures:**
```yaml
kind: service
name: hyperfleet-api
base_path: /api/hyperfleet/v1
error_type_base: https://api.hyperfleet.io/errors/   # optional, for RFC 9457 type URIs
```

The error code prefix is derived from the service name by: (1) stripping common suffixes (`-api`, `-service`, `-server`), (2) removing remaining hyphens, (3) uppercasing. Examples: `hyperfleet-api` -> `HYPERFLEET`, `user-management` -> `USERMANAGEMENT`, `order-service` -> `ORDER`. Error categories follow a fixed set:

| Category | Codes | HTTP Status | Example |
|----------|-------|-------------|---------|
| VAL | Validation errors | 400 | `HYPERFLEET-VAL-001` |
| AUT | Authentication | 401 | `HYPERFLEET-AUT-001` |
| AUZ | Authorization | 403 | `HYPERFLEET-AUZ-001` |
| NTF | Not found | 404 | `HYPERFLEET-NTF-001` |
| CNF | Conflict | 409 | `HYPERFLEET-CNF-001` |
| INT | Internal error | 500 | `HYPERFLEET-INT-001` |

The `rest-api` component generates:
- A `ServiceError` type with RFC 9457 fields
- Error constructors: `NotFound()`, `BadRequest()`, `Conflict()`, `Validation()`, etc.
- A `handleError` function that serializes errors as Problem Details with `application/problem+json`
- Validation errors include a `validation_errors` array with per-field details

## Request Validation

When `request_validation: openapi-schema` is set in the archetype conventions, the `rest-api` component generates middleware that validates request bodies against the generated OpenAPI spec at runtime.

- The generated OpenAPI spec is loaded at server startup
- POST, PUT, PATCH, and upsert request bodies are validated against the schema
- Validation uses `kin-openapi` (or equivalent) to check required fields, type constraints, min/max/pattern
- Validation failures return RFC 9457 Problem Details with per-field `validation_errors`:

```json
{
  "type": "https://api.hyperfleet.io/errors/validation-error",
  "title": "Validation Error",
  "status": 400,
  "detail": "Invalid ClusterSpec",
  "code": "HYPERFLEET-VAL-000",
  "validation_errors": [
    { "field": "spec.region", "message": "property 'region' is missing" },
    { "field": "spec.diskSize", "message": "number must be at least 10" }
  ]
}
```

Entity field constraints (min_length, max_length, pattern, min, max, required) are already encoded in the generated OpenAPI spec. The validation middleware enforces them at runtime without hand-coded validation functions per entity.

## CORS

When `cors: enabled` is set in the archetype conventions (the default for `rest-crud`), the `rest-api` component generates CORS middleware that wraps the HTTP handler chain. The middleware:

- Sets `Access-Control-Allow-Origin`, `Access-Control-Allow-Methods`, and `Access-Control-Allow-Headers` on all responses
- Handles `OPTIONS` preflight requests with a `204 No Content` response
- Is inserted as the outermost middleware layer (before auth, before validation)

Runtime configuration via environment variables:

| Variable | Default | Description |
|----------|---------|-------------|
| `CORS_ALLOWED_ORIGINS` | `*` | Comma-separated list of allowed origins, or `*` for all |
| `CORS_ALLOWED_METHODS` | `GET,POST,PATCH,PUT,DELETE,OPTIONS` | Allowed HTTP methods |
| `CORS_ALLOWED_HEADERS` | `Content-Type,Authorization` | Allowed request headers |

A service declaration can disable CORS via an override if the service is internal-only (e.g. behind a gateway that handles CORS):

```yaml
overrides:
  cors: disabled
```

## OpenAPI and Metadata Endpoints

The `rest-api` component generates discovery endpoints alongside the CRUD routes. These are unauthenticated -- they serve documentation and machine-readable metadata.

**OpenAPI spec endpoint:**
- `GET {base_path}/openapi` -- returns the generated OpenAPI 3.0 JSON spec
- Content-Type: `application/json`
- The spec is the same one embedded for request validation, served at runtime so clients and tooling can discover the API contract

**OpenAPI UI endpoint:**
- `GET {base_path}/openapi.html` -- returns a minimal HTML page that renders the spec using a CDN-hosted Swagger UI or Redoc
- Content-Type: `text/html`
- No build-time dependencies -- the HTML references the CDN script and points to the `/openapi` endpoint

**Metadata endpoint:**
- `GET {base_path_without_version}` (e.g. `/api/hyperfleet` for `base_path: /api/hyperfleet/v1`) -- returns service metadata
- The metadata endpoint is mounted at the base path with the version segment stripped. If `base_path` is `/api/hyperfleet/v1`, the metadata endpoint is at `/api/hyperfleet`. This allows clients to discover the API without knowing the version.
- Content-Type: `application/json`
- Response:
```json
{
  "kind": "API",
  "id": "hyperfleet-api",
  "href": "/api/hyperfleet",
  "version": "v1"
}
```
- `id` is the service name from the declaration
- `href` is the base path without the version segment
- `version` is the version segment from `base_path` (e.g. `v1`)

All three endpoints are generated automatically. No service.yaml configuration needed.

## Generated Runtime Configuration

The generated `main.go` reads runtime configuration from environment variables. These are not configurable in `service.yaml` -- they are deployment concerns.

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `DATABASE_URL` | Yes | -- | PostgreSQL connection string |
| `PORT` | No | `8080` | HTTP listen port |
| `CORS_ALLOWED_ORIGINS` | No | `*` | CORS allowed origins (see CORS section) |

The generated server must read `PORT` from the environment (falling back to `8080`) rather than hardcoding the port. This is required for testability (integration tests need to run the server on a non-default port) and for container orchestration (port assignment by the platform).

```go
port := os.Getenv("PORT")
if port == "" {
    port = "8080"
}
```

Additional environment variables are defined by individual components (e.g. `JWK_CERT_URL` by `rh-sso-auth`, `AUTH_ENABLED` by auth components).

## Open Questions

- Collection naming conventions need enforcement (e.g. `{scope}-{entity-plural}` or `all-{entity-plural}`)

## Path Derivation Rules (must be implemented)

Collection paths must be derived from the entity name (pluralized, lowercased), not from the collection name. The collection name is an identifier for the service declaration; the URL path comes from the entity.

The derivation algorithm: `lowercase(entityName)` then `pluralize`. Multi-word PascalCase names are treated as a single token (e.g. `NodePool` -> `nodepool` -> `nodepools`, `AdapterStatus` -> `adapterstatus` -> `adapterstatuses`). Use `path_prefix` on the collection to override the derived segment when a shorter path is preferred.

Rules:
1. **Unscoped collection:** path = `/{entity_plural}` (e.g. entity `Cluster` -> `/clusters`)
2. **Scoped collection:** path = `/{parent_plural}/{parent_id_param}/{entity_plural}` (e.g. entity `NodePool` scoped to `Cluster` -> `/clusters/{cluster_id}/nodepools`)
3. **Multi-level scope:** chains parent paths recursively (e.g. entity `AdapterStatus` scoped to `NodePool` which is scoped to `Cluster` -> `/clusters/{cluster_id}/nodepools/{nodepool_id}/adapterstatuses`)
4. **`path_prefix` override:** when set on a collection, replaces the entity-derived segment (relative to `base_path`). For scoped collections, the auto-derived parent chain is preserved — only the leaf segment is replaced. If the prefix contains path parameters matching or exceeding the ancestor count, it is treated as a full-path override and used as-is.
