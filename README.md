# STEGO

Service Templates, Extensible Generation & Operations.

STEGO generates common service and client code from YAML declarations and
reusable components. The output is plain Go, with no framework dependency.
Application fills supply domain rules. The requirements are the
Lathe model under `data/`; `lathe check` reports what is designed, built and
proved. Production use requires validation for the selected application and
deployment.
The Kubernetes service component (a retired record, in git history) supplies common
container build files, restricted Pod settings, network policy, and HTTPS probes.
Its workload policies do not cover application-allocated namespaces. The
namespace allocator (a retired record, in git history) has an optional deny-all
policy with admission protection. Allowed traffic and live network enforcement
for the Hypershell Gateway profile remain open; the application has not enabled
that policy.

## Why

LLMs are increasingly writing code. But code involves two kinds of
complexity: essential (your business logic) and accidental (framework
wiring, boilerplate, conventions). LLMs make different accidental choices
every time. Across 100 services, that means 100 subtly different
implementations of the same patterns. Unreviewable. Ungreppable. Unknown
risk surface.

STEGO removes accidental complexity mechanically. Trusted components make
every accidental decision once. The only thing left in the YAML and in
the fills is essential complexity.

## How it works

1. Pick an **archetype** (e.g. `rest-crud`), a curated set of components
   that determines your architecture, conventions, and defaults.
2. Write a **service declaration** (`service.yaml`) with entities, operations,
   component settings, and slot bindings.
3. Write application code for domain rules. **Fills** implement typed slot
   contracts. The CLI component still takes a factory for its command
   definitions. Test each fill with `stego test`, and sign off its evidence
   with `stego fill sign`. `stego test` exits non-zero when a fill records no
   evidence, and names the fill.
4. Run `stego apply` for deterministic Go and browser code generation.
   Plan and apply stop on a bound fill that is not qualified. Validate stops
   on it too, but warns only of a fill with no evidence or no sign-off.
   The output has no runtime dependency on STEGO.

Every service with data access runs on the runtime data path, the only data
path: its commands, its queries and its collection operations run on the
runtime library github.com/910-software-solutions/stego/registry/runtime. Its archetype must
hold the command and query components; a service that declares entities,
commands or queries without them is refused. Its main reads the deployment settings from the environment:
`DATABASE_URL` or `DATABASE_URL_FILE` for the runtime role, `STEGO_SPICEDB_ENDPOINT`
and `STEGO_SPICEDB_KEY_FILE` for SpiceDB (with `STEGO_SPICEDB_CA_FILE`, the certificate
authorities that verify a SpiceDB whose certificate a private authority signs, added to
the system roots), `STEGO_QUERY_CURSOR_KEY_FILE` for the key
of the list cursors, and `STEGO_SERVICE_VERSION` for the release that each audit
row names. It takes the issuer and the audience that the declaration states for
jwt-auth or oidc-auth; when the declaration states none, it reads `STEGO_AUTHN_ISSUER` and
`STEGO_AUTHN_AUDIENCE`. With oidc-auth it finds the key document through the discovery
document of the issuer. With jwt-auth, when the declaration states no public key file, it reads
the key document of the issuer from `STEGO_AUTHN_KEYS_URL` or `STEGO_AUTHN_KEYS_FILE`.
With rh-sso-auth it finds the key document through the discovery document of the
declared issuer, a Red Hat SSO realm, and
reads no key document setting. `STEGO_AUTHN_CA_FILE` adds certificate authorities
for the key document or the discovery document.
With `provider_list: true` of oidc-auth, the service trusts the 1 to 10 providers of the
file `STEGO_SIGN_IN_PROVIDERS_FILE`, each with its own settings and keys. See
[Let one service trust several sign-in providers](docs/operations.md#let-one-service-trust-several-sign-in-providers-oidc-auth).
With oidc-auth, `accept_id_token: true` in the declaration lets the verifier accept
an OpenID Connect ID token as the bearer, for a web client and an API that share one
client ID at a provider with no JWT access token, such as tsidp. No environment
variable turns it on for the one provider of a declaration. The ID token rules apply to a token with a `nonce`, `at_hash`, `c_hash`
or the payload `typ` `ID`, so the web client must send a `nonce` in every authorization
request. See [Accept an ID token as the bearer](docs/operations.md#accept-an-id-token-as-the-bearer-oidc-auth).
The binary runs the modes that the `--mode` option or `STEGO_MODE` selects: api,
worker and controller, all by default. The worker mode also reads
`STEGO_WORKER_DATABASE_URL` or `STEGO_WORKER_DATABASE_URL_FILE` for the worker role,
which runs the outbox worker and the after slots, and `STEGO_RELAY_DATABASE_URL` or
`STEGO_RELAY_DATABASE_URL_FILE` for the relay role, which writes the relationships to
SpiceDB. The worker mode sends each audit entry and anchor to the audit sink: with
`STEGO_AUDIT_SINK_URL` to an HTTPS endpoint as OTLP/HTTP log records, with the token of
`STEGO_AUDIT_SINK_TOKEN_FILE` (read again on each send; `STEGO_AUDIT_SINK_AUTH_HEADER` names
another header for it), the certificate authorities of `STEGO_AUDIT_SINK_CA_FILE` and the client
certificate of `STEGO_AUDIT_SINK_CLIENT_CERT_FILE` and `STEGO_AUDIT_SINK_CLIENT_KEY_FILE`; without
it, to the table `stego_audit_sink.entries` in the service database. A separate sink is the
stronger choice for production, because an administrator of the service database can change
both. The mixin event-publisher is a deprecated alias of the two mixins durable-events, which
stores each change event in the outbox, and kafka-events, which sends it to Kafka. Declare both:
kafka-events needs durable-events, and validate refuses kafka-events alone. With the event-publisher mixin, each write of a collection puts its change event in the
outbox in the transaction of its command, and the worker mode sends it to Kafka: it reads
`STEGO_KAFKA_BROKERS` (or `STEGO_KAFKA_BROKERS_FILE`), `STEGO_KAFKA_TOPIC` for one declared
topic (else each event goes to the topic of its entity, such as `user-management.user`, so the
actions of one row keep their order; the header `stego-event-action` holds the action),
`STEGO_KAFKA_CA_FILE`, `STEGO_KAFKA_CLIENT_CERT_FILE` and `STEGO_KAFKA_CLIENT_KEY_FILE` for
verified TLS, and `STEGO_KAFKA_SASL_MECHANISM` (SCRAM-SHA-512 with `STEGO_KAFKA_USERNAME` and
`STEGO_KAFKA_PASSWORD_FILE`, or OAUTHBEARER with `STEGO_KAFKA_TOKEN_FILE`). The worker mode does
not start without them. It refuses a password, token or client key file that its group may write
or that others may use: in Kubernetes, mount these secrets with `defaultMode: 0400` or `0440`. It
refuses a CA file or a `_FILE` setting that its group or others may write. An event holds the entity,
the action and the ID of the row, and no field value. The controller mode runs the audit jobs under one lease. `/readyz/modes`
answers the readiness of the worker and controller modes. The Kubernetes base runs the api mode and
the worker and controller modes in two Deployments, `<service>` and `<service>-worker` (see
[Probes and modes](docs/delivery.md#probes-and-modes)).
Its binary with the one argument `migrate` is the migration job: it reads
`STEGO_MIGRATION_DATABASE_URL` or `STEGO_MIGRATION_DATABASE_URL_FILE`, runs as the
owner role over verified TLS, refuses a database with tables that it did not make,
and writes the authorization schema, the tables and the tables of the runtime
library before the service starts. It runs again on every release.

The [Go SDK component](registry/components/go-sdk/README.md) generates typed
HTTPS clients from captured OpenAPI contracts. Its transport and optional
telemetry come from STEGO.

The [TypeScript SDK](registry/components/typescript-sdk/README.md) generates
same-origin browser clients, typed models, CSRF transport, and runtime contract
checks. Application code supplies its domain UI.

The [browser backend](registry/components/browser-backend/README.md) generates a
separate Go service for login, encrypted sessions, token renewal, sign-out,
static assets, and the API proxy. It uses the shared health and telemetry code.
Applications supply their pages and domain API. The real Hypershell protocol
check covers Gateway access and session recovery; a complete UI and production
browser deployment remain open.

The [CLI component](registry/components/cli-application/README.md) generates a
separate executable, command parsing, private configuration, and an HTTPS
client. Application code declares command names, paths, and fields. Common
code validates those declarations, binds path parameters, and reserves private
output files before credential requests. It also supplies OIDC browser and
device login, signed ID-token checks, and stored-session refresh. The component
tests use a Record
application. Hypershell tests exercise actual Gateway and service-account
workflows through the generated runtime.

## Prerequisites

- Go 1.26.12+ ([install](https://go.dev/dl/))
- `ssh-keygen` of OpenSSH 8.2 or later on the `PATH`, for a project with a fill that an SSH key signed. `stego
  validate`, `plan`, `apply`, `build` and `fill sign` verify the sign-off with it, and refuse the fill when it is
  missing or cannot run
- `gpgv` of GnuPG on the `PATH`, for a project with a fill that a GPG key signed. The same commands verify that
  sign-off with it

## Build from source

```bash
git clone https://github.com/910-software-solutions/stego.git
cd stego
go build -o stego ./cmd/stego/
go test ./...
```
This produces a `stego` binary in the repo root.

`stego version --json` reports the commit only for a build from a clone. In a git worktree, `.git` is a file and
not a folder, and the Go toolchain (1.26) then records no version control data, so `vcs` and `revision` are
`unknown`. The CI and the release builds run in a clone with `-buildvcs=true`, and they record the commit.

### Check which release a program is

`stego version` prints the release, for example v0.7.0. `stego version --json` also gives the commit in
`build.revision`. Compare the version with the tag of the release and the revision with the commit of that tag. The
`build.json` of the release is signed and holds the same answer under `version`. A program that you build yourself
reports `dev`, and so do the releases up to v0.6.0.

To build a release again with the same bytes, use the commit of its tag, the Go version and the `build_flags` of its
`build.json`. The flag `-ldflags=-X main.version=<tag>` gives the program its version.

### Run the tests that need PostgreSQL

Some tests of `go test ./...` need a PostgreSQL server. Set `STEGO_TEST_POSTGRES_DSN`
to the address of the server. Without it, these tests skip or fail. A missing
result is not a pass. These folders have such tests:

- `cmd/stego`
- `internal/compiler`
- `internal/generator` (auditlog, browserbackend, command, idempotency, oidcauth,
  outbox, postgresadapter, postgresclient, query, restapi, spicedbauthz, tenancy,
  worker)
- `registry/runtime` (audit, lease, ledger, modes, outbox, tenant). These tests
  start a server themselves when the variable is not set.

Start a local server from the image that CI uses (postgres 18.6-alpine, pinned by
digest), and run the tests with it. The container is not privileged. It has limits
on memory, CPU and processes. Its port is bound to 127.0.0.1 only, and Docker
selects the host port. The commands run in a subshell: when a command fails, the
subshell stops, and your shell stays open. On each exit, the trap removes the
container:

```bash
(
  set -eu
  password="$(openssl rand -hex 16)"
  docker run -d --rm --name stego-test-postgres \
    --memory 512m --cpus 1 --pids-limit 256 \
    --security-opt no-new-privileges --cap-drop ALL \
    --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add SETGID --cap-add SETUID \
    -e POSTGRES_PASSWORD="$password" \
    -e POSTGRES_INITDB_ARGS='--auth-host=scram-sha-256 --auth-local=trust' \
    -p 127.0.0.1::5432 \
    postgres@sha256:d3e1620b530c944afa6e887d22eb899824da68e19c52024bf98f5220c88a65b2
  trap 'docker rm -f stego-test-postgres >/dev/null' EXIT
  port="$(docker port stego-test-postgres 5432/tcp | head -n 1 | sed 's/.*://')"
  export STEGO_TEST_POSTGRES_DSN="postgres://postgres:$password@127.0.0.1:$port/postgres?sslmode=disable"
  STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK=1 go test ./...
)
```

The DSN has the form
`postgres://<user>:<password>@127.0.0.1:<port>/<database>?sslmode=disable`.
`STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK=1` lets the generated code connect
without TLS to a server on the loopback address. Use it for local tests only.
Never set it in a deployment.

`go test ./...` at the root does not run the tests of `internal/assure` and
`cmd/assure`, because each has a Go module of its own. Run `go test ./...` in
each of these folders too.

The two examples, `examples/user-management` and `examples/user-management-rhsso`,
are Go modules of their own too. Their tests are the tests of their fills. Run
`go test ./...` in each example folder after `stego apply` has written its `out`
folder; the `examples` check of `sdlc.yaml` runs these steps.

The Python tests of `scripts/test_*.py` are one suite with one command:

```bash
python3 scripts/run-python-tests.py --output python-tests.json
```

It writes the result of each test to the file. A failed test fails the run.

### The environment of the tests

The tests read these variables. The table tells what each one does, and what a
test does when the variable is not set.

| Variable | What it does | When it is not set |
|---|---|---|
| `STEGO_TEST_POSTGRES_DSN` | The address of a PostgreSQL server for the tests (see above). | The tests that need it skip, or fail when `STEGO_REQUIRE_POSTGRES=1`. |
| `STEGO_REQUIRE_POSTGRES` | Set to `1` to make a test fail, not skip, when `STEGO_TEST_POSTGRES_DSN` is not set. CI sets it. | A test without a server skips. |
| `STEGO_REQUIRE_PROVISIONING_POSTGRES` | Set to `1` to run the provisioning test of `internal/generator/postgresclient`. It creates and removes databases and roles, so give it a server of its own, such as the one above, and never a shared server. | The test skips. |
| `STEGO_REQUIRE_POSTGRES_VERSIONS`, `STEGO_TEST_POSTGRES16_DSN`, `STEGO_TEST_POSTGRES_NEWEST_DSN`, `STEGO_TEST_POSTGRES15_DSN` | Set `STEGO_REQUIRE_POSTGRES_VERSIONS=1` to run the version tests of the provisioning lifecycle in `internal/generator/postgresclient`: the same statements on PostgreSQL 16 and on the newest major version, and the refusal of PostgreSQL 15. Each `_DSN` variable is the superuser URL of a server of its own, of that version; the test starts a container of the pinned image of `localtest.PostgresVersions` for each one that is not set. Never give them a shared server. | The version tests skip. |
| `STEGO_TEST_SPICEDB`, `STEGO_TEST_SPICEDB_KEY` | The gRPC address and the preshared key of a SpiceDB server that runs already. | The tests of `internal/generator/command` and `internal/compiler` start a SpiceDB container (`authzed/spicedb:v1.57.0@sha256:a170d372c9f6b921bb6849064df6ca3566dd5b174882c1a2c4300c2ae1d60efd`). |
| `STEGO_REQUIRE_NODE` | Set to `1` to make the tests of `internal/generator/browsertelemetry` and `internal/generator/typescriptsdk` fail, not skip, without Node.js and the packages of their `testdata` folders (`npm ci --prefix <folder>/testdata`). CI sets it. | Without Node.js, these tests skip. |
| `STEGO_LATHE`, `STEGO_REQUIRE_LATHE` | `STEGO_LATHE` is the path of the Lathe CLI for the tests of `internal/assure` and `cmd/assure` (the default is `node_modules/.bin/lathe`; run `npm ci` first). Set `STEGO_REQUIRE_LATHE=1` to make them fail, not skip, without it. CI sets it. | Without the Lathe CLI, these tests skip. |
| `STEGO_BROWSER`, `STEGO_REQUIRE_BROWSER_VIEW` | `STEGO_BROWSER` is the path of a Chrome or Chromium executable for the browser tests of the architecture view in `internal/compiler`. Set `STEGO_REQUIRE_BROWSER_VIEW=1` to make them fail, not skip, without it. | These tests skip. |
| `STEGO_REQUIRE_BROWSER_LOGOUT` | Set to `1` to run the native browser logout test of `internal/generator/browserbackend`. It runs in the browser-logout CI job, which installs the browser. | The test skips. |
| `STEGO_REQUIRE_KEYCLOAK_PROVIDER` | Set to `1` to run the tests of `internal/generator/keycloakprovider` against a real Keycloak. They run only in their CI job (`GITHUB_ACTIONS=true`). | The tests skip. |
| `STEGO_KUBERNETES_LIVE_ROTATION`, `STEGO_TEST_NAMESPACE`, `STEGO_TEST_POD_UID` | The token rotation test of `internal/generator/kubernetesclient` on a live cluster. `scripts/check-kubernetes-token-rotation.py` sets them in the Pod that it starts in a dedicated namespace. | The test skips. |
| `STEGO_ALLOCATION_LIVE`, `STEGO_ALLOCATION_NAMESPACE`, `STEGO_ALLOCATION_SUFFIX` | Set `STEGO_ALLOCATION_LIVE=1` to run the allocation test of `internal/generator/kubernetesservice` on a live cluster, from a Pod with the CA file and the token of an allocation account. `STEGO_ALLOCATION_NAMESPACE` is its control namespace, and `STEGO_ALLOCATION_SUFFIX` is eight lower-case letters or digits that make its names unique. | The test skips. |
| `STEGO_TEST_PROJECTED_DATABASE_URL_FILE` | The path of a database URL in a mounted Secret, for the configuration test of `internal/compiler` in a Pod. | The test skips. |
| `STEGO_TEST_RUNS` | A persistent folder for the checked module cache of the tests (`internal/localtest`): the cache is `localtest-modules` in it, about 3 GB when it is full. The first fill writes one notice line with the folder, and is refused when its file system has less than 6 GB free. Remove the folder to free the space; the next test run fills it again. | The cache is `localtest-modules` in the user cache folder, such as `~/.cache/localtest-modules`. |
| `STEGO_TEST_MODULES` | The absolute path of a download folder of Go modules, such as one that a hermetic build makes from `internal/localtest/testdata/modules/go.sum`. The tests that build a generated service then take each module from it, with no network and no fill, and still check each one against `go.sum`. | The tests fill `localtest-modules` as above. |
| `STEGO_TEST_GLIBC_POSTGRES_DSN` | The superuser URL of a running PostgreSQL server whose databases have the glibc locale `en_US.utf8` of the libc provider, for the cases of the code-point order of the unique indexes in `internal/generator/postgresadapter` (ST-SUP-RC01-OC57-T03). Never give it a shared server: the test makes and drops databases and roles. | The test starts a container of `localtest.GlibcPostgresImage` (`pgvector/pgvector` of PostgreSQL 18.6 by digest) with 0.4 of one CPU. |
| `STEGO_TEST_MODULE_PROXY`, `STEGO_TEST_MODULE_SUMS` | Read only by a test build of stego (`go build -tags stegotestmodules`), which the tests that run the stego binary build: the file URL of the download folder of the checked module cache of `internal/localtest`, and a file of its checked `go.sum` lines. The fill checks of that binary take each module from the cache and each hash from the lines, with no sum database on the network; a module or a hash that neither gives is refused. `localtest.GoEnv` sets both; do not set them yourself. A product build of stego holds no code that reads them. | The test build takes the module sources of a product build: proxy.golang.org and sum.golang.org. |
| `STEGO_CRUD_BOUNDTEXT_SEED` | A whole number that seeds the random text of ST-SUP-RC20-OC57-T03 in `internal/generator/restapi`, so a failure that the test logged replays with the same values. | The test draws a new random seed and logs it when it fails. |
| `STEGO_TEST_PINNED_GO` | The `go` command of the pinned official Go SDK (`python3 scripts/prepare-compiler-toolchain.py --download --output <folder>`). The build tests of `cmd/stego` need it. | The tests use the `go` that runs them. The build tests skip when it is not the pinned SDK. |

Variables that end in `_ARTIFACTS` or `_DUMP`, and `STEGO_UPDATE_GOLDEN`,
only copy or write again what a test makes. A test proves the same without them.

## Quick start

Set up environment and initialize a new project:

```bash
export STEGO_REGISTRY=/path/to/stego/registry
export PATH="/path/to/stego:$PATH"
mkdir my-service && cd my-service
git init
stego init --archetype rest-crud --module github.com/my-org/my-service
```

The scaffold of each archetype passes `stego validate` as written. An archetype that cannot be empty writes its example content from the
registry: `rpc-service` writes a proto file with one method, one query on it
with its fill and the fill's test, and the settings that the query needs;
`browser-service` writes an API prefix, one route and an index page. The fill
of the query carries no signature, so `stego validate` gives a warning for it.
Before plan, apply and build accept it, list your key in `SIGNERS`, run
`stego test`, then `stego fill sign get-greeting`. The
[rpc-service guide](registry/archetypes/rpc-service/README.md) goes on from
the scaffold to the first tenant, its first administrator and the first row.
The service takes the name of the project folder. The scaffolds of `rest-crud`
and `rpc-service` have the base path `/api/<name>/v1`, for the first major
version of the API. When the folder holds no `go.mod`, `stego init` writes one
with the module path of `--module`, or of `STEGO_MODULE`, or
`github.com/example/service`, and the Go version only. Each later command reads
the module path from `go.mod`, and refuses a `STEGO_MODULE` that differs from
it. A `go.mod` that the folder already holds stays as written. Use
`stego init --archetype <name> --empty` for a scaffold with no example
content. It then names each setting that you must give before `stego validate`
accepts the declaration.

Make the project in its own Git repository. `stego init` writes
`.stego/.gitignore`, so the apply lock and the saved plan, which are local
state, stay out of the commit and out of the build. This file keeps the two
files out of a new service only. If a service committed them before, remove
them from the index once and commit the change:

```bash
git rm --cached .stego/apply.lock .stego/plan.yaml
git commit -m "Stop tracking the local STEGO state"
```

If only one of the two files is in the commit, give only that file.
Commit `.stego/config.yaml`
(the registry pin) and `.stego/state.yaml` (the record). Each shipped archetype generates
the service on the runtime data path: generated commands and queries carry all
data access, in the transaction of one tenant, and each operation is decided
for the verified caller. Until the former data path is removed, STEGO reads the
record of the repository's HEAD commit to choose the data path, and it refuses
a project with no record outside a Git repository.

The record ends with the line `record_sha256: <digest>`, the SHA-256 of every
byte before it (record format version 7). `stego drift`, `stego plan`,
`stego apply` and the fleet sweep refuse a record whose digest does not hold
as broken, so a record cut short by a bad merge or a partial copy is never
read as current. The digest has no key: it detects damage, not tampering.
Someone who edits the record can write a digest of their own, or turn it into
an older format version, which has none; review and the Git history guard
against that. Keep the record's LF line ends: a checkout that turns them into
CRLF changes the bytes the digest covers, and STEGO refuses the record. On
Windows, add the line `.stego/state.yaml -text` to `.gitattributes`.

Consumers can compose a pinned common registry with local application
extensions (a retired record, in git history). Common component copies are not
required. Application output paths use `component_namespaces`; offline builds
can select an explicit verified vendored checkout.
Use the path of your STEGO checkout for `/path/to/stego`.
This creates a `service.yaml` scaffold and a `fills/` directory. Edit
`service.yaml` with your entities and operations:

```yaml
kind: service
name: my-service
archetype: rest-crud
language: go
base_path: /api/my-svc/v1
error_type_base: https://api.example.com/errors/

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
overrides:
  postgres-adapter:
    schema_generation: tables-v1
    writer_lease: "off"

entities:
  - name: Todo
    resource_type: todo
    permissions: {create: public, read: view, list: view, update: edit, delete: edit}
    public_reasons: {create: a new todo has no resource to decide on before it exists}
    fields:
      - { name: title, type: string, min_length: 1, max_length: 255 }
      - { name: completed, type: bool, default: false }

collections:
  todos:
    entity: Todo
    operations: [create, read, update, delete, list]
```

The service needs pooled tenancy, SpiceDB authorization and the audit log. Each entity names
its resource type and the permission of each operation. The example gives
the create of a top-level entity `public`, with a reason. Note: `public`
decides no permission. Each signed-in caller of the tenant can then create
rows. To limit the create, give it a permission instead. A create of an entity
with no parent is then decided on the service-level resource of the tenant
(see [A command with no resource member](docs/commands-queries-workers.md#a-command-with-no-resource-member)).
A create under a parent is decided on the parent through its reference, so it
stays `public`. A pooled service also names its tenant
provisioning: the resource type, with a definition of its own, on which an operator
is allowed to provision and retire tenants. The deployment names the operators
(see [Name the operators of a service in its deployment](docs/operations.md#name-the-operators-of-a-service-in-its-deployment)).
The service keeps the list of who belongs to which tenant, and a signed-in person
can open a tenant and invite others (see
[Let several people share one tenant](docs/tenant-members.md)). For a person of
another company who may see one row, see [Say what a guest of another company may see](docs/guests.md).

A collection is served at a path that STEGO makes from its entity name, not
from the collection name: the base path, then the entity name in lower case
and in the plural. Thus the collection `todos` of the entity `Todo` is served
at `/api/my-svc/v1/todos`, and a collection of the entity `StockItem` is served
at `/api/my-svc/v1/stockitems`, also when the collection has the name
`stock-items`. A collection that is scoped to a parent entity puts the path of
the parent's collection and the scope parameter before it. To use another
path, give the collection `path_prefix`, for example `path_prefix:
/stock-items`, which comes after the base path.

The last segment of `base_path` is `/v` and the number of the major version of
the API. `stego validate` refuses a service with HTTP routes whose base path
has no such number, because a later major version would have no address beside
this one. One program can serve two versions, such as `/v1` and `/v2`: see
[Versions of an API](docs/api-versions.md).

A route of a scoped collection names each ancestor of the row, such as
`/workspaces/{workspace_id}/projects/{project_id}/tickets/{id}`. The handler
decides a permission only on the deepest resource that the route names: the
row for a read, an update, a patch and a delete, and the parent for a list, a
create and an upsert. For each ancestor above it, the handler checks only that
the row exists in the tenant and is of the ancestor above it in the path. A
missing, wrong or denied path gives the same 404. Thus a project that is shared
with a user is open to that user through these routes, also when the user may
not view the workspace. When a row must also need the permission of its parent,
write that rule in the schema as an intersection, for example
`permission view = viewer & parent->view`. A caller with no grant on the deepest
resource learns nothing of the ancestors. A caller with a grant on it learns no
field of an ancestor, but on a path of two or more levels it can find out, from
200 against 404, whether an ancestor above the parent is of the next ancestor,
and the `href` of the row names each ancestor.

Because a list decides the read permission of the parent, a user who may view
one shared row, and not its parent, gets 404 for the list of the rows of that
parent. For example, a user who may view one variant of a listing, and not the
listing, gets 404 for `/listings/{listing_id}/variants`, and 200 for
`/listings/{listing_id}/variants/{id}`. To let such a user list the rows that
are shared with the user, also declare a collection of the entity with no
scope: its list gives each row that the caller may view, from all parents.

The body of a create, an update, an upsert and a patch of a collection is a
JSON object. Send it with the header `Content-Type: application/json`. A body
with no `Content-Type`, or with another media type, such as
`application/merge-patch+json`, gets a 400 validation problem with the
message `the request body is not valid`, and the request changes nothing.
The answer of a row holds the members `kind` (the name of the entity) and
`href` (the path of the row), which the API sets. Thus a field of an entity
that a collection serves must not have the name `kind` or `href`: checking
refuses such a field and names the remedy.

The operations of a collection are `create`, `read`, `update`, `delete`,
`list`, `upsert` and `patch`, and `activity` and `viewers`, which show who
changed and who viewed a row (see [Show who changed and who viewed a
row](docs/activity.md)). An update (`PUT <path>/{id}`) takes the whole
row. A patch (`PATCH <path>/{id}`) changes only the fields that
its body gives, and only the fields that the collection names in
`patchable`:

```yaml
entities:
  - name: Cart
    resource_type: cart
    permissions: {create: public, read: view, list: view, update: edit, patch: edit, delete: manage}
    ...
collections:
  carts:
    entity: Cart
    operations: [create, read, update, list, patch]
    patchable: [name, seller_ref]
```

A collection with `patch` must give `patchable`, and `patchable` needs
`patch`. The entity names the permission of the patch in `permissions`, as
for each operation. A patchable field must be a field of the entity, and must
not be computed, a `ref`, an implicit field or the scope field of the
collection, or have `writable: create` or `writable: never`. A patch body
may hold only the patchable fields, `kind` (the name of the entity), and a
field that a collection write cannot change with its stored value. The
names must match in letter case. A patch refuses each other member with a
400 validation problem that names the member (rest-api 4.24.0), such as a
field that is not patchable or the new name of a field that has an `id`, and changes
nothing. The OpenAPI document gives the body of the patch as the schema
`<Collection>PatchRequest`, with `additionalProperties: false`.

A patch is a JSON merge patch (RFC 7396, from rest-api 4.49.0, decision
ST-SUP-Q243): a member that the body leaves out keeps its field, and a
member whose value is `null` clears an optional patchable field. The
OpenAPI document marks the member of each optional patchable field
`nullable`. `null` of a required field gets 422 with a validation problem
that names the member, and changes nothing. The Go client gives a nullable
member the type `nullable.Nullable[T]` (go-sdk 3.0.0): call `SetNull` to
clear the field. The `before_patch` slot gets each member of the body in
`patch_fields`, and the `after_patch` slot gets each changed field in
`updated_fields`: a field that `null` clears is there with the value `""`, and
is also in `cleared_fields` with `true`, so a gate can refuse a clear. The
merge applies at the top level only: a member of a `jsonb` field replaces the
whole stored value, and its nested objects are not merged. An update (`PUT <path>/{id}`) replaces the whole row, so it also
clears an optional field that it leaves out. A field that is the subject of a relationship
(`subject_source: field`) is set at the create only: an update or a patch
that changes it, also to empty, gets 400 with the name of the field. Thus
an update must give that field with its stored value: an update that leaves
it out changes it to empty, and also gets 400 (walkthrough 27, P2-NULL). To
clear the other optional fields of such a row, send an update that leaves
them out and gives the related field. The `apply` command of the
generated CLI changes a resource that it finds with this patch, so a
collection is an apply resource only when it has `create`, `list` and
`patch`, has no scope, and both the create and `patchable` hold a text field
`name` (see the [cli-application
README](registry/components/cli-application/README.md#the-apply-command)).

A create, an update and an upsert take in the body only the fields of the
entity, by their API names, and `kind`. The names must match in letter case.
The body may also give `id`, `href` and each field that the server sets, as a
read gives them, so a client can send back a row that it read: the server
ignores these values. Each other member, such as a typo, the new name of
a field that has an `id` or `tenant_id`, gets a 400 validation problem that names the
member (rest-api 4.27.0), and the request changes nothing. An implicit field
of the collection may only be left out or given with the value of the
collection. The OpenAPI document gives the body as the schema
`<Entity>CreateRequest` or `<Entity>UpdateRequest`, with
`additionalProperties: false`; it marks a member that the server sets
`x-output-only`, and a member that the body may only repeat `x-kept`.

The path of a scoped collection names the parent of a create, an update or an
upsert. A body may leave the scope field out, or give the value of the path. A
body that gives another value gets a 400 validation problem that names the
field (rest-api 4.8.0), and the request changes nothing. An update does not
move a row to another parent.

A field that only a command or a worker changes, such as a status, takes the
setting `writable` (rest-api 4.13.0):

```yaml
      - { name: sku, type: string, writable: create }
      - { name: status, type: enum, values: [open, closed], default: open, writable: never }
```

`always` (the default) lets each collection write set the field. `create` lets
only a create set it. `never` lets no collection write set it: a create stores
its default, so the field must be optional or have a default. An update, an
upsert and a patch that give such a field another value than the stored one
get a 400 validation problem that names the field, and change nothing. A body
that leaves the field out, or gives its stored value, keeps the stored value,
so a client can send back a row that it read. A `secret` field is never
compared: a body that gives it gets a 400, so the body must leave it out. A
`patchable` list cannot name
such a field. The OpenAPI document marks the field `readOnly` in the entity
schema, and the update takes its own request schema, in which the field is
optional.

Put the SpiceDB schema at `authz/schema.zed`:

```zed
definition user {}

definition service {
	relation operator: user
	relation admin: user
	permission provision = operator
	permission retire = operator
}

definition todo {
	relation owner: user
	relation viewer: user
	permission view = owner + viewer
	permission edit = owner
}

definition outbox_destination {
	relation operator: user
	permission resolve = operator
}
```

The type `outbox_destination` is the resource on which an operator resolves a
parked outbox message (ST-SUP-RC29-OC20). Checking refuses a schema without it.
Give `resolve` to the operators only.

A denied operation answers 404, the same answer as a missing row, also when the
caller may read the row. For example, a viewer who reads a todo with 200 gets 404
on its delete. So an answer never tells a caller that a row it may not change
exists. The owner decided this rule for each operation on 2026-11-11
(ST-SUP-RC29-OC02, ST-SUP-RP11-LC06). A command or a query refusal that the
declaration names keeps its own status, such as 403.

Generate and build:

```bash
stego validate      # check service.yaml against registry
stego plan          # see what will be generated
stego apply         # generate code into out/
stego deps          # resolve and check project dependencies
go build -o service ./out
```

Run the following STEGO commands from the project directory that contains
`service.yaml`. The build command keeps that working directory unchanged.

A generated file that is missing, as in a clone with no `out/` folder, holds
no hand edit: `stego apply` writes it again with no flag, and the plan names it
as `restore`. A generated file that you changed stops the apply until you
restore it or run `stego apply --replace-hand-edits`.

`stego validate` prints every fault of the declaration, or that there is none.
With `--json` it prints one JSON document for an agent: `accepted`, the
`faults` (each with its rule, path, value found, allowed values and message),
and the `settings` that checking resolved. Each setting has its `path`, its
`value` and `default`, which is `true` when checking filled the value in
because the declaration leaves it out, such as `idempotency.retention` with
`24h`, or `tenancy.kind` with `pooled` and `audit.level` with `change` for a
declaration that says nothing of tenancy or audit. A default that the
declaration leaves is a setting that is not a default, such as `tenancy.kind`
with `single`, and its reason is the setting `tenancy.reason` or
`audit.reason`. Each command gets `commands[i].retry_on_conflict` with `0` and
`commands[i].lock_timeout` with `2s` when it leaves them out, each slot
binding gets `slots[i].runs_as` with `tenant` when it does not run as system, and each
observation gets `observations[i].counts` with `attempt`. A declaration that
names no modes gets `modes` with `api`, `worker` and `controller`, and each worker
with an `every` trigger gets `workers[i].single` with `true` and, when it is
single, `workers[i].lease_ttl` with `15s`. Each schema change with a step gets
`schema_changes[i].phase`, the phase of its last step in `schema_history`:
`expand` while it is open, `contract` when it is finished.
It also holds the `warnings`: notices about parts of the declaration that
checking accepts, each with the parts of a fault, such as the mixin
`event-publisher`, a deprecated alias of `durable-events` and `kafka-events`.
Without `--json`, the warnings come after the faults. A warning does not change
`accepted` or the exit code.

Run `stego deps` after apply and after changes to application imports. It runs Go
module resolution, module verification, and package dependency checks. It uses
temporary module files, then saves `go.mod` and `go.sum` with transaction recovery.
Commit both files. A command failure or an input change stops the update.
The command has a five-minute limit. It checks up to 10,000 Go source and module
files, with a total size limit of 256 MiB. Local replacement directories must
exist. Their Go source and module files are checked for changes too.

Dependency resolution uses `GOWORK=off` and clears `GOFLAGS` for its Go commands.
Other Go environment settings, including private module and proxy settings,
remain in effect. Plan and apply do not resolve or download dependencies.
These checks do not replace application tests or dependency security review.

Adapter version 4 requires verified database TLS by default. Configure
`sslmode=verify-full` and a trusted server certificate. The
database TLS contract (a retired record, in git history) describes private trust roots,
host fallbacks, and the explicit loopback test exception.

Set `DATABASE_URL` or `DATABASE_URL_FILE` for the service database. The file
setting supports mounted secrets with bounded reads and private file permissions.
See database secret sources (a retired record, in git history) for the source
rules and restart behavior.

The generated HTTP server uses a five-second header deadline, 30-second read and
write deadlines, a 60-second idle deadline, and a 32 KiB header limit setting.
SIGINT and SIGTERM start shutdown. Active requests have ten seconds to finish.
After that interval, the server closes remaining connections and reports an
error. Deferred resource cleanup runs before process exit. These defaults serve
the current request-response API. Long-lived streams need a separate deadline
policy. Network deadlines do not stop application code that ignores cancellation.

The service of this quick start is on the runtime data path. Before you start
it, set the `STEGO_AUTHN_` settings above. Incomplete settings stop startup.

Add business logic via fills:

```bash
stego fill create admin-policy --slot before_create --collection todos
stego apply         # generate the shared slot contracts
# implement fills/admin-policy/fill.go and add its tests
stego deps          # include dependencies used by the fill
stego test          # run fill tests and record their evidence
stego fill sign admin-policy   # sign off the evidence with your key
stego fill status   # show each bound fill and its qualification
# add the binding shown below to service.yaml, then apply again
stego apply
```

```yaml
slots:
  - collection: todos
    slot: before_create
    gate: [admin-policy]
```

To declare commands, queries, workers and observations, and to write their
fills, see [docs/commands-queries-workers.md](docs/commands-queries-workers.md). For the settings of a
field, the secret fields, the methods of a handle and the decision of each, the change events and the
tests of a fill, see the developer reference [docs/fills.md](docs/fills.md). To take the change events
of another service, see [docs/subscriptions.md](docs/subscriptions.md). To give a row a photo, a PDF or
another file, see [docs/files.md](docs/files.md), and for object storage and a malware scan
[docs/object-storage.md](docs/object-storage.md). To keep the rows of an entity in a tree, such as folders
in folders, see [docs/trees.md](docs/trees.md). To give the rows of an entity a trash or an archive, see
[docs/trash-and-archive.md](docs/trash-and-archive.md). To delete rows with the row that they belong to, such as
the tasks of a project, see [docs/follows.md](docs/follows.md).

A change of a stored row names the version of the row that the app read, in `If-Match`. A change with no version gets
428, and a change of an old version gets 412. See [docs/row-versions.md](docs/row-versions.md).

New fill methods return an error until you implement them. They use the generated
slot types and include a constructor and an interface check. STEGO does not
replace existing fill files.

The fill of a command, a query or a worker implements the slot
`command.command`, `query.query` or `worker.worker`. Its `fill.yaml` names no
collection: the command, query or worker that names the fill is its binding.
Declare the command, query or worker with its `fill` first. Then
`stego fill create` writes its fill, also before the apply that writes its
contract. This fill ships in the service with write access to your data, so it
must be qualified, as a slot fill is, before plan and apply accept it:

```bash
stego fill create place-order --slot command.command   # New() gives the fill
stego fill create open-orders --slot query.query       # the function Fill
stego fill create fulfill-orders --slot worker.worker  # New(), for the trigger
stego test          # test the fills against the contracts that apply writes
stego fill sign place-order      # sign each fill with your own key
stego fill sign open-orders
stego fill sign fulfill-orders
stego apply         # write the contracts in out/commands, out/queries, out/workers
stego deps          # resolve the modules, then check the fills again
go build ./out
```

`stego test` tests these fills against the generated code that apply plans to
write, so you can qualify a fill before the apply that writes its contract.
The project's files do not change. The contract digest of such a fill covers
the part of the generated package (`out/commands`, `out/queries` or
`out/workers`) that the fill compiles against: the declarations of its own
command, query or worker, and the declarations that the fill uses, such as the
repository of an entity. A change to that part makes the fill stale. A new or
changed command, query or worker does not make the other fills stale, unless it
changes a declaration that they use. A fill folder that holds
only `fill.yaml` does not stop apply: apply writes the contract, then names the
fill to write. Then write the fill, and run `stego test`, `stego fill sign`
and `stego apply`: `stego deps` and `stego build` refuse a fill that is not
qualified, as plan and apply do, and `stego build` also refuses a fill signed
against an older contract than the revision holds. `stego test` passes only
`-v`, `-race`, `-count` (1 or more), `-timeout` and `-failfast` to `go test`,
reads no Go environment file, and records evidence only when at least one
test of the fill ran and passed.

Each unfinished fill returns `ErrNotImplemented`, and its test passes while
the fill refuses each call. When you write the fill, the test fails and tells
you to replace it with the tests of what the fill does. The test compares the
text of the refusal, not the variable, so it compiles when you remove the
variable. For an older scaffold test, see [the upgrade
guide](docs/upgrade.md#write-the-tests-of-your-fills).

**Upgrade:** before this release, STEGO did not qualify the fills of commands,
queries and workers. Now plan and apply refuse each such fill that has no
current signed evidence, and name it. For each fill that they name, run
`stego test`, then `stego fill sign <name>`.

A fill must be qualified before a binding can use it. `stego test` runs the
fill tests and, when they pass, records the evidence in the fill's `fill.yaml`:
the digests of the fill's files and of its slot contract, and the compiler that
ran the tests. `stego fill sign <name>` signs that evidence with your own key,
which git config names (`user.signingkey`, with `gpg.format ssh` for an SSH
key). STEGO never makes or uses a key of its own. The project's `SIGNERS` file
lists the keys that may sign, in the SSH allowed signers format. A fill is
qualified when its evidence matches its current files and contract and a key
in `SIGNERS` signed it. A change to a fill's files or to its contract makes the
fill stale, so run `stego test` and `stego fill sign` again.

Apply saves a transaction record before it changes output. If apply stops before
completion, run `stego recover`. Recovery verifies the record and all affected
files before it completes the saved changes. A conflicting file stops recovery.
Plan and drift refuse to report complete output while a transaction is pending.
Source edits made after an interruption are preserved for the next plan.

Do not remove `.stego/apply.lock` while a STEGO process runs. The file remains
after normal use; the operating system releases its lock when the process stops.
One apply can change up to 64 MiB of file contents. Its saved transaction record
has a 128 MiB limit. Recovery tests cover process interruption on Linux. Other
programs can still observe separate file replacements during apply.

## Run the example

A complete example with fills is included in `examples/user-management/`.
It runs on the runtime data path and demonstrates the rest-crud archetype:

- **Tenancy and authorization**: each operation runs in the caller's tenant and
  is decided in SpiceDB (`authz/schema.zed`), and each write leaves an audit row
- **Collections** with multi-path access (org-scoped users + global user list)
- **base_path** for route prefixing (`/api/user-mgmt/v1`), which ends in the
  major version of the API
- **RFC 9457** error responses with `application/problem+json`
- **Envelope** response format with cursor pagination (`items`, `next`)
- **Patch** operation with pointer-field request struct for partial updates
- **Upsert** with natural-key conflict resolution
- **List search** (`?search=field = 'value' and ...` on list endpoints)
- **Implicit fields** under path prefixes (`/user-activity`, `/org-activity`)
- **OpenAPI validation** middleware via kin-openapi
- **Slot wiring**: gate (RBAC policy), fan-out (welcome message), and
  short-circuit chain (org name validation + provisioning)
- **Change events**: the event-publisher mixin sends the change event of each
  write to Kafka through the outbox

```bash
export STEGO_REGISTRY=/path/to/stego/registry
export PATH="/path/to/stego:$PATH"
cd /path/to/stego/examples/user-management
stego validate
stego plan
stego apply
stego deps
go build -o service ./out
```

## Work as a team

Each person works on a feature branch, and runs the whole chain on it (see
[The chain on a branch](#the-chain-on-a-branch)). One person then merges the
branches into `main`, one at a time. This section tells how to merge a branch
when `main` changed after the branch started. In walkthrough 19, two feature
branches that each added an entity, a collection and a command conflicted in
34 files: 28 generated files and 6 written files.

### The chain on a branch

Do these steps in this order for a branch that adds a command with a fill. In
the example, the branch `feature/reviews` adds the command `hide-review` and
its fill:

```sh
git fetch origin
git switch -c feature/reviews origin/main
# 1. Change the declaration: add the entity, the collection and the command.
# 2. Make the fill, then write its Go files and its tests in fills/hide-review.
stego fill create hide-review --slot command.command
# 3. Record the evidence and sign it.
stego test
stego fill sign hide-review
# 4. Check, plan and apply.
stego validate
stego plan
stego apply
# 5. Test and sign again: current evidence stays, and a changed contract gets new evidence.
stego test
stego fill sign hide-review
# 6. Resolve the dependencies and build.
stego deps
go build ./out
```

`stego apply` refuses a command whose fill has no `fill.yaml`, so make the
fill before the apply. `stego plan` refuses a fill with no evidence or no
sign-off, so run `stego test` and `stego fill sign` before the plan. When the
declaration needs an add step, `stego plan` says so and saves no plan, and
`stego apply` writes the add step. The apply can change the contract of the
fill, such as with the add step, and then the evidence of the fill is stale:
thus run `stego test` and `stego fill sign` again before `stego deps` and the
build. When the evidence is current, they keep it and change no file. If the author of
the fill is not in `SIGNERS`, see
[Who signs the fills](#who-signs-the-fills).

### The files of a merge

A STEGO project holds two kinds of files.

- **Generated files.** `stego apply` writes them from the declaration:
  `out/`, `deploy/`, `architecture/`, `Containerfile`, the CI file and the
  record `.stego/state.yaml`. `stego deps` writes `go.mod` and `go.sum`. Do
  not merge them by hand: take the files of `main`, and let STEGO write them
  again from the merged declaration. A merge by hand gives files that no
  declaration makes, and `stego drift` and `stego apply` refuse them.
- **Written files.** People write them: `service.yaml`, the proto files, the
  SpiceDB schema (`authz/schema.zed`), the Go files and the tests of each fill,
  and `SIGNERS`. The `fill.yaml` of each fill is written by `stego fill create`,
  and `stego test` and `stego fill sign <fill>` add its evidence and its
  sign-off.

### Do not keep both sides of a conflict in service.yaml

When two branches each add an entity at the end of the entity list, Git sees
like lines in the two new entities, such as `fields:` and `- name: status`. It
then lines up the two entities, and a resolution that keeps both sides mixes
their fields. In walkthrough 19, such a resolution gave the first entity no
fields and the second entity two `status` fields. It also gave two
`schema_history` blocks, which the YAML parser refuses as a duplicate key, and
two add steps at position 1. `stego plan --base` found the lost fields
(ST-GEN-INV33: the head removes a field that no schema step declares), but
only because it ran against the right base. Thus do not resolve a conflict of
the declaration line by line. Take the declaration of `main`, and apply the
change of the branch to it again.

### The order of a merge

Do these steps in this order. `<base>` is the commit of `main` before the
merge, or the tag of the release that runs now (see [the upgrade
procedure](docs/upgrade.md#the-procedure)). The SIGNERS check of
`stego validate` and `stego plan` reads the `SIGNERS` of `<base>`. With the
tag of a release, each fill that a key signed which a reviewed change added
after that release gets a warning, so give that check the commit of `main`
(see [Who signs the fills](#who-signs-the-fills)). In the example, the branch
`feature/reviews` adds the fill `hide-review`.

First get the last state of the branches, and see if `main` changed after the
branch started:

```sh
git fetch origin
git switch main && git merge --ff-only origin/main
git merge-base --is-ancestor main origin/feature/reviews && echo "fast-forward"
```

If the command prints `fast-forward`, `main` did not change after the branch
started, and the branch already holds the files that STEGO writes from its
declaration. Then do these steps, and not the steps below:

1. See if the branch changes `SIGNERS`:

   ```sh
   git diff main origin/feature/reviews -- SIGNERS
   ```

   If the command shows a change, stop. Review the change of `SIGNERS` on its
   own, before the merge (see [Who signs the fills](#who-signs-the-fills)).
   When the branch is itself that change, such as a branch that only adds a
   key, see that it changes nothing else:
   `git diff --stat main origin/<branch>` names only `SIGNERS`. Then a person
   whom the `SIGNERS` of `main` lists reviews the change, and you merge the
   branch with step 3. A branch that also changes a `fill.yaml`, such as a
   rotation of a key, does not merge: split it (see
   [Who signs the fills](#who-signs-the-fills)).
2. Review each fill that the branch changes:
   `git diff --stat main origin/feature/reviews -- fills`.
3. Merge the branch with `git merge --ff-only origin/feature/reviews`.
4. Run `stego validate`, `stego drift` and `go build ./out`, and then the
   tests of the service:

   ```sh
   stego test
   go test ./...
   ```

   `stego test` runs the tests of each fill, and `go test ./...` runs all the
   Go tests of the project, also those of the generated code.

Else do these steps:

1. See if the `SIGNERS` of the branch is not the `SIGNERS` of `main`. Use
   two dots: the diff compares the two files as they are now:

   ```sh
   git diff main origin/feature/reviews -- SIGNERS
   ```

   If the command shows nothing, go to step 2. This is also true after the
   change of `SIGNERS` of the branch was merged on its own. If it shows a
   change, the branch changes `SIGNERS`, or `main` changed it after the branch
   started. Do not merge a change of the branch to `SIGNERS` with this
   merge. Review it on its own (see [Who signs the fills](#who-signs-the-fills))
   and merge it in a change of its own first, or leave it out: step 2 takes
   the `SIGNERS` of `main`. Do not use three dots (`main...`) here: that diff
   shows the change of the branch against the commit where it started, and
   thus shows the change also after `main` merged it.
2. Start the merge, keep a copy of the fill folders of the branch, and take
   the generated files, the declaration files and `SIGNERS` of `main`.
   `git restore` also removes the files that the branch added in these
   folders, such as its migrations. `--no-ff` makes sure that Git does not
   move `main` to the branch:

   ```sh
   git merge --no-ff --no-commit origin/feature/reviews
   cp -r fills/hide-review ../keep-hide-review
   git restore --source=HEAD --staged --worktree -- out deploy architecture .stego/state.yaml go.mod go.sum service.yaml proto authz SIGNERS
   git diff --cached -- SIGNERS
   ```

   The last command must show nothing: the merge keeps the `SIGNERS` of
   `main`. A project with no `SIGNERS` file in `main` leaves `SIGNERS` out of
   the `git restore` command.

   Give `git restore` only the paths that the project holds, and add
   `Containerfile` and the CI file when the project holds them. For each
   other conflict in `fills/`, such as the `fill.yaml` of a fill that the
   branch did not change, take the side of `main` with
   `git checkout --ours -- <file>`.
3. Apply the change of the branch to the declaration again. Read it with
   `git diff HEAD...origin/feature/reviews -- service.yaml proto authz`, and
   add its entities, collections, commands, proto messages and SpiceDB
   definitions to the files of `main`. Do not copy its `schema_changes` add
   step or its `schema_history` line: `stego apply` writes them again, after
   the steps of `main`.
4. Put the fill folders of the branch back, with their Go files and tests:
   `rm -rf fills/hide-review && cp -r ../keep-hide-review fills/hide-review`.
   The evidence in its
   `fill.yaml` is now stale, because the contract of the fill changed.
5. Run the chain:

   ```sh
   stego test
   stego fill sign hide-review
   stego validate
   stego plan --base <base>
   stego apply --base <base>
   stego deps
   go build ./out
   ```

   `stego test` records new evidence for each fill whose files or contract
   changed, and keeps the current evidence of the other fills. Review each
   fill whose evidence it recorded, then sign it. `stego plan` says that the
   declaration needs the add step and saves no plan; `stego apply --base`
   then writes the add step and its migration at the next position. If
   `stego validate` or `stego plan` gives a warning that a sign-off counts
   only because of a key that the change adds to `SIGNERS`, stop: step 2 did
   not take the `SIGNERS` of `main`.
6. Commit the merge only when the build passes, then run the tests of the
   service, `stego test` and `go test ./...`.

Merge the next branch in the same way, from the new `main`.

### Migration numbers follow the merge order

The migration of a schema step is `step_<position>_<change>_<phase>`, and the
position is the place of the step in `schema_history` (see [The migrations of
the steps](docs/schema-changes.md#the-migrations-of-the-steps)). Thus the
position follows the merge order, not the order in which the branches were
made. On its branch, the add step of `feature/reviews` was
`step_0001_add-review_expand`. After `main` merged `feature/payouts` first, it
is `step_0002_add-review_expand`, and `step_0001_add-payout_expand` holds
another body.

A database keeps the name and the digest of each migration that it ran in its
ledger. A database that ran the build of a branch thus has a ledger that the
build of `main` does not accept: the migration Job of `main` stops at its
ledger check (stage `migrate.ledger_check`) and changes nothing. Thus:

- Give each feature branch a preview database of its own, and remove it after
  the merge.
- Do not run the build of a branch on a database that `main` uses, such as a
  shared preview database.
- If a shared preview database ran the build of a branch, make it again: drop
  it, create it, and run the migration Job of `main`, or restore a backup of
  it that is older than the run of the branch. Do not change the ledger by
  hand.

### Who signs the fills

Each person signs with their own key, which their git configuration names. A
fill is qualified only when a key that `SIGNERS` lists signed its current
evidence. STEGO never signs with a key of its own; do not sign with a shared
key or a CI key. When the author of a fill is not in `SIGNERS`, a person in
`SIGNERS` reviews the fill at the merge, and then runs `stego test` and
`stego fill sign <fill>` with their own key. `stego validate` and `stego plan`
name each fill that a key outside `SIGNERS` signed.

`stego fill sign <fill>` keeps a sign-off that already signs the current
evidence with a key that `SIGNERS` lists, writes nothing, and says so. Thus a
fill that no branch changed keeps its `fill.yaml`, and gives no conflict at
the merge. To sign such a fill again, such as with your own key in place of
the key of another person, give `--force`.

A change to `SIGNERS` in a branch is a change of who may qualify fills. Review
it on its own before the merge, and protect `SIGNERS` with a CODEOWNERS rule.
When `SIGNERS` in the working folder is not the `SIGNERS` of the base,
`stego validate` and `stego plan` give a warning for each fill whose
sign-off counts only because of a key that the change adds, or whose line in
`SIGNERS` it changes, such as a removed `namespaces=` option. The base is the
merge base of the branch and the default branch (`origin/HEAD`, else `main`
or `master`), or the ref of `--base`. The warning names the fill, the signer
and the base. With `--strict`, each such fill is a fault. `stego fill sign
<fill>` does not keep such a sign-off: it signs the fill again with your key,
and says so.

When there is no base, the check does not run, and the command writes a
`NOTE` on standard error that says why: the folder is in no Git repository,
the repository has no commit, or it has no default branch, as in a CI
checkout of one commit. Any other failure of Git stops the command. With
`--strict`, no base is a fault. Thus in CI, give `stego validate` the base
commit of the pull request:

```sh
stego validate --strict --base "$PR_BASE_SHA"
```

For GitHub Actions, `PR_BASE_SHA` is `${{ github.event.pull_request.base.sha }}`,
and the checkout needs that commit, such as with `fetch-depth: 0`.

#### The checks of a pull request

Run these checks in CI for each pull request, in this order. Each one must
exit 0:

```sh
stego validate --strict --base "$PR_BASE_SHA"
stego test
stego plan --strict --base "$PR_BASE_SHA"
stego drift
```

- `stego plan --strict` refuses a branch whose generated files are not those
  that its declaration gives: the plan would create, update or delete a
  generated file or change the record, or the declaration needs add steps.
  The refusal names the count of each action, and the remedy: run
  `stego apply` and commit the files that it writes. Without `--strict`,
  `stego plan` prints the same plan and exits 0. Before STEGO 3.255.0,
  `stego plan --strict` also exited 0 there (walkthrough 23, T-N).
- `stego drift` refuses a generated file that a person changed by hand, which
  a plan does not show.

When the checks of a pull request need a change of `SIGNERS` that another
pull request makes, such as the key of a new signer of a fill, merge the
`SIGNERS` pull request first. Then run the checks of the other pull request
again from a new event: push a new commit to its branch, such as with
`git rebase origin/main` and `git push --force-with-lease`, or with
`git commit --allow-empty`. A re-run of the old checks does not do this: it
keeps the old `pull_request.base.sha`, whose `SIGNERS` does not list the new
key, so the SIGNERS check refuses the fill again.

In a release pipeline, the base of the SIGNERS check is the commit of the
default branch that you release, such as `--base origin/main`: each pull
request checked its change of `SIGNERS` before the merge. Do not give it the
tag of the running release. Then each key that was added after that release
looks added, and `--strict` refuses its fills (see [the upgrade
procedure](docs/upgrade.md#the-procedure)).
When your policy needs the reviewer's own signature on each merged fill, run
`stego fill sign --force <fill>`.

To revoke a key, remove its line from `SIGNERS`, and sign each fill that it
signed again with a key that `SIGNERS` lists. Else each such fill is not
qualified after the merge, and `stego validate`, `stego plan` and the build
refuse it. To find the fills, remove the line in a working folder, then run:

```sh
stego fill status
```

Each fill whose sign-off only the removed key made shows `unsigned` with the
reason `SIGNERS does not list its key`. The fault of such a fill says to sign
it with a listed key. Do not add the removed key to `SIGNERS` again.

A branch that changes `SIGNERS` and a `fill.yaml` together has no merge path:
step 1 of [the order of a merge](#the-order-of-a-merge) merges a change of
`SIGNERS` only when `git diff --stat` names only `SIGNERS`. Thus make a
rotation of a key in three pull requests, and merge each one before you start
the next:

1. A pull request that changes only `SIGNERS`: it adds the line of the new key
   and keeps the line of the old key. A person whom the `SIGNERS` of `main`
   lists reviews it, and it merges by step 1.
2. A pull request that changes only the `fill.yaml` of each fill that the old
   key signed: run `stego test`, then `stego fill sign --force <fill>` with a
   key that `SIGNERS` lists, such as the new key. The old key is still listed,
   so each other fill stays qualified.
3. A pull request that changes only `SIGNERS`: it removes the line of the old
   key. `stego fill status` on its branch shows no fill as `unsigned`.

When the old key must go at once, such as a key that was stolen, merge the
pull request of step 3 first. Until the pull request of step 2 merges, each
fill that only the old key signed is not qualified, and the build of `main`
refuses it.

A GPG key of `SIGNERS` that is revoked or expired, as its armored block in
`SIGNERS` says, no longer qualifies a fill, also for a sign-off that it made
before (STEGO 3.252.0): sign such fills again with a valid key. For an SSH
key, the check reads only the options of its line, such as `valid-before`.

#### When the author of a fill is not in SIGNERS

An author whom `SIGNERS` does not list cannot run `stego validate`,
`stego plan`, `stego apply`, `stego deps` or a build of the service until a
person in `SIGNERS` signs each new or changed fill. These commands refuse the
fill, and name it. `stego fill sign <fill>` with the key of the author still
signs and exits 0, but it prints a warning that names the fingerprint of the
key and the two fixes. The sign-off names the fingerprint of the key, not the
path of a key file. For a GPG key that signs with a subkey, the warning and the
sign-off name the fingerprint of the primary key, as `SIGNERS` and
`gpg --armor --export` name it.

The `signer` of a sign-off in `fill.yaml` is only a label. Do not trust a fill
because of it. `stego validate`, `stego plan` and the build make the trust
decision: they verify the signature over the current evidence against the keys
that `SIGNERS` lists.

The author can do these steps:

1. Change the declaration, run `stego fill create <fill> --slot <slot>`, and
   write the Go files and the tests of the fill.
2. Run `stego test`. It records the evidence of each fill whose tests pass.
   Correct each fill until its tests pass.
3. Optionally, run `stego fill sign <fill>`, and read the warning.
4. Commit the written files (`service.yaml`, the proto files,
   `authz/schema.zed` and `fills/`), push the branch, and ask a person in
   `SIGNERS` to continue.

The person in `SIGNERS` gets the branch of the author, such as
`feature/reviews`:

```sh
git fetch origin
git switch feature/reviews
git diff origin/main feature/reviews -- SIGNERS
```

If the last command shows a change, review the change of `SIGNERS` on its own
first (see [Who signs the fills](#who-signs-the-fills)). The diff has two dots,
so it shows nothing once `main` holds the same `SIGNERS`. Then they review the
fills, and run the chain from step 3 of [The chain on a
branch](#the-chain-on-a-branch) on the branch with their own key: `stego test`, `stego fill sign <fill>`, `stego validate`,
`stego plan`, `stego apply`, `stego test`, `stego fill sign <fill>`,
`stego deps` and the build. They commit the result and push it with
`git push origin feature/reviews`. Then the author gets it with
`git pull --ff-only`, and can run all commands on the branch again, until a
fill changes.

To sign fills yourself, add your key to `SIGNERS` with the line that the
warning shows, in a change that a person in `SIGNERS` reviews and merges on
its own. When `SIGNERS` lists your key, your sign-offs count and you need not
sign again.

## Commands

This table comes from the CLI command records of the spec. Do not edit it by
hand; see [Specification checks](#specification-checks).

<!-- stego:generated cli-commands -->
| Command | Usage |
|---|---|
| `stego apply` | `stego apply [--saved-plan] [--replace-hand-edits] [--base <ref>] [--strict] [--check-start-unconfined]` |
| `stego architecture export` | `stego architecture export --format structurizr\|mermaid [--view <view>]` |
| `stego architecture facts` | `stego architecture facts --topic personal-data\|tenant-isolation\|access\|audit\|data-protection\|owner-code\|retention\|configuration [--json]` |
| `stego assets` | `stego assets --directory <folder> --output <zip>` |
| `stego build` | `stego build --source <repo> --revision <commit> [--module <path>] --target <path> --go <sdk>/bin/go --work <folder> --output <folder> --module-cache <folder> [--check-start-unconfined]` |
| `stego build download` | `stego build download --source <repo> --revision <commit> [--module <path>] --target <path> --go <sdk>/bin/go --output <folder> [--runtime-folder <stego checkout>/registry/runtime]` |
| `stego build verify` | `stego build verify --record <file> --record-sha256 <digest> --artifact <file>` |
| `stego build verify-source` | `stego build verify-source --record <file> --record-sha256 <digest> --source <folder>` |
| `stego compat` | `stego compat --base <ref> [--json]` |
| `stego deps` | `stego deps` |
| `stego drift` | `stego drift` |
| `stego env check` | `stego env check --requirements <platform-requirements.yaml> <environment-file>` |
| `stego fill create` | `stego fill create <name> --slot <slot> [--component <component>] [--collection <collection>]` |
| `stego fill sign` | `stego fill sign [--force] <name>` |
| `stego fill status` | `stego fill status` |
| `stego fill upgrade` | `stego fill upgrade` |
| `stego fix` | `stego fix [--dry-run]` |
| `stego fleet` | `stego fleet --digest <digest> <checkout>...` |
| `stego fleet vex` | `stego fleet vex --registry <folder> <checkout>...` |
| `stego image build` | `stego image build (--build-record <file> --build-record-sha256 <digest> --application <file> \| --after <file> --build-result <folder>) --trust-store <file> --trust-store-sha256 <digest> [--entrypoint <name>] --output <folder>` |
| `stego image export` | `stego image export --record <file> --record-sha256 <digest> --image <folder> --build-record <file> --work <folder>` |
| `stego image publish` | `stego image publish (--record <file> --record-sha256 <digest> --image <folder> --build-record <file> \| --after <file> --image <folder>) --spdx-bundle <file> --cyclonedx-bundle <file> --signer-issuer <url> --signer-subject <identity> --gh <path> --source-repository <owner/name> --repository <repo> --registry-ca <file> --registry-ca-sha256 <digest> --credentials <file> [--token-origin <origin>]... [--blob-origin <origin>]... --work <folder>` |
| `stego image retrieve` | `stego image retrieve --record <file> --record-sha256 <digest> --build-record <file> --repository <repo> --registry-ca <file> --registry-ca-sha256 <digest> --credentials <file> [--token-origin <origin>]... [--blob-origin <origin>]... --work <folder> --spdx-bundle <file> --cyclonedx-bundle <file> --signer-issuer <url> --signer-subject <identity> --gh <path> --source-repository <owner/name>` |
| `stego image sign` | `stego image sign --image <folder> (--record-sha256 <digest> \| --after <file>) --spdx-bundle <file> --cyclonedx-bundle <file> --signer-issuer <url> --signer-subject <identity> --gh <path> --source-repository <owner/name>` |
| `stego image verify` | `stego image verify --record <file> --record-sha256 <digest> --image <folder> --build-record <file> --work <folder> --spdx-bundle <file> --cyclonedx-bundle <file> --signer-issuer <url> --signer-subject <identity> --gh <path> --source-repository <owner/name>` |
| `stego init` | `stego init --archetype <name> [--empty] [--module <path>]` |
| `stego lifecycle supersede` | `stego lifecycle supersede --registry <folder> (--component <name> \| --runtime <module>) --digest <digest> --successor <digest> [--successor-component <name>] --fails-after <YYYY-MM-DD> --needs-declaration-change yes\|no --needs-fill-change yes\|no --summary <text> [--reference <url>]...` |
| `stego lifecycle withdraw` | `stego lifecycle withdraw --registry <folder> (--component <name> \| --runtime <module>) --digest <digest> --fails-after <YYYY-MM-DD> --reason <text> [--reference <url>]...` |
| `stego migration identity` | `stego migration identity [--parts] [<project-dir>]` |
| `stego plan` | `stego plan [--show] [--base <ref>] [--strict]` |
| `stego recover` | `stego recover` |
| `stego registry add` | `stego registry add <component folder>` |
| `stego registry compose` | `stego registry compose` |
| `stego registry consumers` | `stego registry consumers <component> <checkout>...` |
| `stego registry curate` | `stego registry curate <archetype folder>` |
| `stego registry declare-slot` | `stego registry declare-slot <component> <slot> --contract <contract file>` |
| `stego registry define-port` | `stego registry define-port <port folder>` |
| `stego registry evidence` | `stego registry evidence <component> --kind <security-review\|benchmark\|design-review\|reference-comparison\|conformance> --file <evidence file>` |
| `stego registry fills` | `stego registry fills --slot <slot> [--component <component>]` |
| `stego registry graduate` | `stego registry graduate <component>` |
| `stego registry inspect` | `stego registry inspect <component> \| --archetype <name> [--json]` |
| `stego registry introduce` | `stego registry introduce <component folder> --stage <alpha\|beta> --sunset <date>` |
| `stego registry promote` | `stego registry promote <component> --to <common registry checkout> [--sunset <YYYY-MM-DD>]` |
| `stego registry release` | `stego registry release <component> --version <version>` |
| `stego registry retire` | `stego registry retire <component>` |
| `stego registry search` | `stego registry search [--provides <port>] [--requires <port>] [--slot <slot>]` |
| `stego registry sunsets` | `stego registry sunsets <checkout>...` |
| `stego test` | `stego test [--] [<test arguments>...]` |
| `stego validate` | `stego validate [--json] [--strict] [--base <ref>]` |
| `stego version` | `stego version [--json]` |
<!-- stego:end -->

The environment file of `stego env check` has a schema that STEGO owns: see
[docs/environment-file.md](docs/environment-file.md), with one example file.

The standing check of the registry pin in `stego validate`, `stego plan` and `stego apply` reads the lifecycle records at the head of a git registry with git: each git call has the deadline `STEGO_GIT_TIMEOUT` (2m by default, at most 24h) and the whole read stops after four deadlines. git settings given in the environment (`GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_<n>` and `GIT_CONFIG_VALUE_<n>`, or `GIT_CONFIG_PARAMETERS`) are not used for this read; give the credentials of the registry through a credential helper in your global git config instead.

### What a release record proves

`stego registry add` and `stego registry release` keep, in `releases.yaml` of the
component's folder, the digest of each file that the component emits for two
contrast declarations, for each released version. A version is major.minor.patch,
with no pre-release and no build metadata. `stego registry compose` and `stego plan`
refuse a component whose emitted code moved under its version, and, for a source
pinned at a Git commit, a record that lost or rewrote a release that an earlier
commit of that source recorded. Know these limits:

- The digests cover the two contrast declarations only. They are a sample: emitted
  code that changes only for other inputs, such as a second entity or another value
  of a setting, keeps the same digests.
- A plain registry folder or `STEGO_REGISTRY` has no history, so its record is
  compared only with the emitted code, not with earlier records.
- When the generator of a component does not declare what it reads, add and release
  print a warning with the words `reads not checked`: its reads are not compared
  with the component's declaration.

### What the quality bar holds

`stego registry graduate` moves a component to ga only with the quality bar at its
current digest: a passed security review, benchmark and design review, a conformance
pass for each port it provides, and a reference comparison that decides every promise,
each recorded with `stego registry evidence` in `evidence/<component>.yaml`.
`stego registry compose` and `stego plan` hold every ga component of a registry source
that keeps evidence to the same bar:

- A source keeps evidence when it holds an `evidence/` folder or, pinned at a Git
  commit, when any earlier commit of its history held a file under `evidence/`
  (every parent of a merge is read). Removing the folder does not leave the bar.
- Evidence is append-only across the commits of a pinned source, and counts only
  from the source that supplies the component.
- A registry cannot excuse a component from the bar. The only excuse is the list
  compiled into stego (`gaBeforeTheBar` in `internal/registry/ladder.go`), which names
  a component and its exact digest; any change of the component holds it to the bar.
  The list is empty.
- A pinned source must hold its full history: a vendored copy that is a shallow clone
  is refused (vendor with a full clone), and replace refs and grafts are ignored.
- A plain registry folder or `STEGO_REGISTRY` has no history, so only the files it
  holds now are checked.

## Concepts

Six nouns: **Archetype**, **Component**, **Mixin**, **Service Declaration**, **Collection**, **Fill**.
Seven operators: `use`, `with`, `mixin`, `gate`, `chain`, `fan-out`, `map`.

The full specification is the Lathe model under `data/`; `npx lathe serve`
browses it. The prose specs are retired; each record that came from one cites it at the commit that last held it.

### Specification checks

`lathe check` loads the model and fails on any error: data that breaks the
model, a test file without the ID of its test record, a manual test in STEGO's
own spec, a component or runtime package no aggregate lists. The workflow
`spec.yml` runs it on every pull request with the Lathe commit it pins, which
moves together with the schema in `lathe.config.json`. Write the data only
through `lathe <aggregate> <command>` or the Lathe plugin's tools, never by
editing `data/*.jsonl`. For merges, enable Lathe's row-by-row driver once per
clone:

```sh
git config merge.lathe.driver './node_modules/.bin/lathe merge-data %O %A %B %P'
git config merge.lathe.name 'Lathe row-by-row merge of data/*.jsonl'
```

The user doc standard (ST-STD-DOCS) keeps this README current. The
docs it holds are the files that `internal/assure/testdata/user-docs.txt`
lists. Each `stego` command and flag in them must exist in the spec and be
built, each relative link must resolve, and each whole service declaration must
pass `stego validate`. The change gate refuses a change that alters a command
that a doc names, unless the same change updates that doc. The command table
above is generated; after a change to a CLI command record, write it again
and commit the result:

```sh
go test ./internal/assure -run TestOwnTree -update-docs
```

## Release notes

To move a running service to a newer release, follow [the upgrade
guide](docs/upgrade.md). It gives the procedure, the release notes of each
change that needs an action from you, such as a new Secret or the move of a
browser-service database to its new roles, and the steps of each action. For
the work after the upgrade, such as the rotation of a password or a key and a
restore from a backup, see [Day-2 operations](docs/operations.md).

### Nested routes: a grant on the deepest resource is enough; check your schema

Before this release, a route of a scoped collection also decided the read
permission of each ancestor in the path. Now it decides a permission only on
the deepest resource that the route names (ST-SUP-Q156). For each ancestor
above it, it checks only that the row exists and is of the ancestor above it.

This can give more access to an existing service. For example, with
`permission edit = owner + organization->edit` on a member, an owner of the
member who may not view the organization could not change the member before.
Now that owner can. `stego validate` and `stego plan` warn about each such
permission (the rule `scoped-access`). Each warning names the entity, the
permission and the parent, and gives the intersection that keeps the earlier
access, such as:

```zed
permission edit = (owner + organization->edit) & organization->view
```

Read each warning, and change the schema where the earlier access is the one
you want.

The user-management examples do this for `member`: its view is now
`organization->view` and its edit is
`(owner + organization->edit) & organization->view`. Thus an owner of a member
who may not view its organization no longer finds that member in the list
`all-users` either.

## License

Apache License 2.0. See [LICENSE](LICENSE).
