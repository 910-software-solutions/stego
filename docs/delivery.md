# Deliver a service with Argo CD

`stego apply` writes the files that deliver a service. It writes no value that differs per environment: the
platform supplies those values.

## What STEGO writes

- `deploy/base/`: a plain kustomize base. Its image is `stego.invalid/<service>:set-by-overlay`, which no registry
  serves. The container has one `env` entry for each variable that the service reads. See "Secrets and
  configuration".
- `deploy/base/migration-job.yaml`, when the service has a migration job: a Job that runs the schema migration of
  the release. See "The migration Job".
- `deploy/components/secret-files/`, when a variable of the service comes from a secret: an opt-in kustomize
  Component that gives each secret as a file. See "Secrets as files".
- `deploy/components/fs-group/`, next to `secret-files`: a second opt-in kustomize Component that sets the pod
  `fsGroup` 65532 on the Deployment and on the migration Job, so that the process can read the files. Use it only on
  a cluster other than OpenShift. See "Secrets as files".
- `Containerfile`: the offline Containerfile of the image that the base runs. It builds with the Go SDK, the
  settings and the arguments of `stego build`, with the module proxy off, from the Go modules at
  `/cachi2/output/deps/gomod/pkg/mod`, where the Go module prefetch of Konflux puts them. The build holds the modules
  to `go.sum` (`-mod=readonly`), and `go mod verify` checks the module cache. The file does not turn off the network
  itself: build it in the hermetic mode of Konflux, or locally with `--network=none`. The final image is `scratch`
  with the executable `/service` and the CA certificates. The build stage runs the start check of the executable
  (see "Check the start before a release"), so a service that would stop at its start gives no image. The image runs as the user `65532:65532`, so it starts with the
  read-only root file system and the `/tmp` emptyDir of the base. For a local build, mount a writable copy of the
  module cache folder of `stego build download` at that path, for example
  `buildah build --network=none -v "$PWD/modules-copy:/cachi2/output/deps/gomod/pkg/mod" -f Containerfile .`.
  The build stage copies `go.mod`, `go.sum`, the output folder, the `fills` folder when it holds a fill, and each
  folder of the project that a `replace` directive of `go.mod` names with no version (a local module). A local
  module out of the project folder, in a folder whose name is not plain (a space, or a first `_` or `.`), or in a
  folder that holds the output folder is not copied, and the plan says so: move it to a plain folder of the
  project. A module in another local module folder is copied with that folder. After you add a `replace`,
  `stego deps` runs with no new apply, and the next `stego apply` writes the Containerfile again.
  `stego apply` checks the text that it writes against the offline shape before it writes the file, and the record
  keeps the digest of the file: `stego apply` and `stego drift` refuse a hand edit, so do not edit it. Check out the
  file with LF line ends: a CRLF checkout changes the digest.
- `deploy/argocd/applicationset.yaml`, when the declaration has `delivery.argocd`: an Argo CD ApplicationSet. Its git
  files generator reads the platform's environment files. Each Application has one source: the overlay at the
  `destination.overlay_path` of its environment file, in the repository of the environment files.

## What the platform must do

1. Write one overlay for each environment. The overlay must pull the base as a remote git resource, pinned to the
   full 40-character commit of the release. `stego apply` prints the exact line in the plan and writes it in the
   header of the ApplicationSet, for example:

   ```yaml
   resources:
     - https://git.example/orders.git//deploy/base?ref=0123456789abcdef0123456789abcdef01234567
   ```

2. Set the image by digest in each overlay. A pod with the placeholder image does not start.
3. Give each service a locked AppProject: restrict `sourceRepos` and `destinations`, and refuse the namespaces
   `kube-system` and `argocd`. STEGO refuses the project `default`.
4. Choose the revision of the environment files. A full commit pins them. A protected branch follows them.
5. Let the shared pipeline run the migration job on a new empty database (see "Check the start before a release").

## Probes and modes

The binary of a service on the runtime data path runs the modes api, worker and controller. When the declared
modes hold the api mode and the worker or controller mode (all three is the default), the base writes two
Deployments:

| Deployment | File | Modes (`args`) | Readiness | Service |
|---|---|---|---|---|
| `<service>` | `deploy/base/deployment.yaml` | `--mode=api` | `/readyz/modes` | The Service selects it. |
| `<service>-worker` | `deploy/base/worker-deployment.yaml` | `--mode=worker`, `--mode=controller` | `/readyz/modes` | No Service selects it, and it has no container port. |

- Each Deployment runs as a ServiceAccount of its own name: `<service>` in `deploy/base/service-account.yaml`, and
  `<service>-worker` in `deploy/base/worker-service-account.yaml`. Thus a token or an audit line of a worker pod
  does not name the identity of the API, and a platform can grant each one apart. A cluster permission states no
  mode, so the RoleBinding of the base binds both ServiceAccounts.
- Upgrade note: before this change, the worker pods ran as the ServiceAccount `<service>`. A grant that you made
  outside the base for `<service>` does not apply to `<service>-worker`. Before you apply a release that has
  `worker-service-account.yaml`, give the same grant to `<service>-worker`, where the worker needs it:
  - a workload identity annotation, such as `eks.amazonaws.com/role-arn` (IRSA) or
    `iam.gke.io/gcp-service-account`, and the trust policy of that role, which names the ServiceAccount;
  - `imagePullSecrets` on the ServiceAccount, when your overlay adds them there;
  - a Vault Kubernetes auth role, whose `bound_service_account_names` must name `<service>-worker`;
  - on OpenShift, an SCC that you granted to the ServiceAccount (`oc adm policy add-scc-to-user`);
  - each RoleBinding or ClusterRoleBinding that your platform made for `<service>`.

  If you do not, the worker pods start without that grant: they cannot pull the image, or they cannot get their
  cloud or Vault credentials.
- The liveness probe of each one is `/livez`. It answers 200 while the process runs, and it reads no database
  and no broker, so an outage of a dependency does not restart a pod. It answers from the first moment of the
  process, also while the start waits (see [A start that waits and a start that
  stops](#a-start-that-waits-and-a-start-that-stops)). A script that must know that the service serves reads
  `/readyz` or `/readyz/modes`, and not `/livez`.
- A `browser-service` serves HTTPS and no plain HTTP, so its two probes have the scheme `HTTPS`. Kubernetes does not
  check the certificate of a probe. If an overlay gives another service the certificate `STEGO_HTTP_TLS_CERT`, that
  overlay must also patch `scheme: HTTPS` into each `httpGet` of the Deployments of the service.
- `/readyz/modes` of the api pod tells whether the pod can take requests of the API: it reads the api mode only,
  which the pod runs, and not the worker and controller modes. Thus an outage of Kafka or of the audit sink does
  not remove the API from the endpoints of its Service. It answers 503 while the HTTP server does not accept, at
  shutdown, and from the start when the database does not hold a table or a column that the code of the release
  needs, such as after a roll back past a contract step (see [Which older releases can run on a newer
  database](operations.md#which-older-releases-can-run-on-a-newer-database)). Then a rollout stops at its first
  pod, and the pods that serve stay.
- `/readyz/modes` of the api pod stays 200 while SpiceDB or the database is down. This is a decision (walkthrough
  24): each api pod uses the same SpiceDB and the same database, so a readiness that reads them would remove every
  pod from the endpoints of the Service at the same time. Then each client gets a refused connection or a 503 of the
  router, with no `Retry-After` and no problem body, and the pods come back only after the next probes. A pod that
  stays ready answers each request that it cannot serve with 503 and `Retry-After` of 1 to 3 s, and the detail names
  the cause: `the authorization provider cannot decide the request now` for SpiceDB, and `the database of the
  service cannot serve the request now` for the database (rest-api 4.38.0). It serves again at the first request
  after the dependency is back. The Kubernetes guidance on probes and the reports of outages that such readiness
  checks made say the same: a readiness probe checks what only this pod can fix, not a dependency that all pods
  share. A new pod waits, alive and not ready, while it cannot reach SpiceDB (see [A start that waits and a start
  that stops](#a-start-that-waits-and-a-start-that-stops)), so a rollout during the outage waits at its first pod,
  and goes on when SpiceDB is back. To see such an outage,
  alert on the 503 answers of the service, on the warn lines `query: the authorization provider could not decide
  the read` and `command: the authorization provider could not decide`, and on the probes of SpiceDB and of the
  database.
- `/readyz/modes` answers 503 and names the cause when a worker stopped, such as
  `worker: not ready: the component inbox-order-changes stopped`. A service with several subscriptions has one
  inbox for each, `inbox-<subscription>`, and the text names each inbox that stopped or that fails, joined by
  `; `. No traffic goes to the worker Deployment, so
  its readiness removes nothing from a Service. It shows a stopped worker in `kubectl get pods` and in the
  `Available` condition, and a new release whose worker cannot start does not complete its rollout.
- `/readyz/modes` also answers 503 while a destination of the outbox fails each delivery in a row. The Kafka
  destination fails after 5 attempts in a row that fail at the broker, such as in a broker outage:
  `worker: not ready: the destination kafka fails: broker-unavailable`. Each such attempt also writes the log
  line `kafka.delivery_failed` with the failure class. The first delivery that the broker acknowledges makes the
  worker ready again.
- Each Deployment has the environment entries of the variables that its modes read. A variable that only the
  worker mode reads (`read_by_mode: worker` in the platform requirements), such as `STEGO_WORKER_DATABASE_URL`,
  `STEGO_RELAY_DATABASE_URL`, the audit sink settings and the Kafka settings, is only in the worker Deployment.
  Thus the API pod holds no credential of the worker role, the relay role or Kafka.
  A variable that only the api mode reads (`read_by_mode: api`), such as the CORS settings `CORS_ALLOWED_*` and
  the gRPC settings, such as `STEGO_GRPC_ADDR` and `STEGO_GRPC_STREAM_TIMEOUT`, is only in the api Deployment. The worker Deployment and the migration Job do not get it. From grpc-application 2.4.0, the
  gRPC TLS files `STEGO_GRPC_TLS_CERT` and `STEGO_GRPC_TLS_KEY` are read by the api mode too, so only the api
  Deployment mounts the Secret `<service>-grpc-tls`, which holds the private key of the gRPC server. The worker
  modes serve no gRPC call. The two variables are required when the process runs the api mode.
- A variable of a client program of the service, such as `APPLY_CONFIG` of the generated CLI, is in no pod:
  from cli-application 1.20.0 the platform requirements do not list it.
- The `args` select the modes, so neither Deployment has an entry of `STEGO_MODE`.
- The pods of the worker Deployment have the label `app.kubernetes.io/name: <service>-worker`, so that the
  selector of `<service>`, which does not change, takes none of them.
- The Components `secret-files` and `fs-group` patch both Deployments.
- Give each Deployment its own replicas in the overlay, such as `replicas: [{name: orders, count: 3}, {name:
  orders-worker, count: 2}]`.

A service whose declared modes hold only the api mode, or only the worker and controller modes, gets one
Deployment, with the readiness `/readyz/modes`. A browser service has no modes: it gets one Deployment with the
readiness `/readyz` of health-check.

Upgrade: before this release, the one Deployment `<service>` ran every mode, as `STEGO_MODE` selected. After the
upgrade it runs the api mode only, whatever `STEGO_MODE` holds, and `<service>-worker` runs the worker and
controller modes. Remove an overlay patch that sets `STEGO_MODE` or the readiness probe of `<service>`.

### The api Deployment needs the worker Deployment

The relay of the authorization tuples runs in the worker mode only. After a write commits, the relay writes its
tuples to SpiceDB: the grants of the first administrators that Provision gives, the owner of a new row, and each
grant and removal of a command. Until the relay writes them, SpiceDB does not know them. Thus, when the api
Deployment runs and no pod of `<service>-worker` runs:

- The api pod accepts each write, but its tuples stay in the outbox.
- A first administrator of a new tenant gets 404 on each command that is decided on the service resource of the
  tenant, such as a create with no parent.
- The creator of a new row gets 404 when it reads the row.
- A write answers `Authz-Revocation: pending`, and its status route stays `pending`. A read with
  `Authz-Revocation-After` waits until the wait cap, then answers `Authz-Revocation: pending` with the 404.
- `/readyz/modes` of the api pod stays 200. This is correct: the readiness of the API does not read the worker modes, so
  an outage of the worker does not remove the API from its Service. Thus readiness does not show this case.

When the worker pod starts, the relay delivers the tuples in order, and the grants and rows become visible. No
write is lost.

Do these steps:

1. Deploy the two Deployments together. The base lists both in `kustomization.yaml`, so Argo CD and
   `kubectl apply -k` apply both.
2. Before you provision a tenant, make sure that the worker Deployment is available:
   `kubectl rollout status deployment/<service>-worker`.
3. Give the worker Deployment at least one replica in each overlay. More replicas are safe: each relay claims a
   message with a lease, so only one relay delivers it.
4. Monitor the `Available` condition of `<service>-worker`, and alert when it is false. A write whose status stays
   `pending` past the wait cap is also a sign that no relay runs.

## Secrets and configuration

The base names each Secret, each ConfigMap and each key. It never holds a value. The platform makes the Secrets
and the ConfigMap with its own tool, for example the External Secrets Operator, Sealed Secrets, SOPS or a kustomize
generator in the overlay. `deploy/platform-requirements.yaml` lists the same names, and `stego env check` checks an
environment file against them.

- A secret variable takes its value from a key of a secret need, for example:

  ```yaml
  - name: DATABASE_URL
    valueFrom:
      secretKeyRef:
        name: orders-database
        key: url
  ```

  The Secret is `<service>-<need>`, and the key is a key of that need. The entry has no `optional` flag, because
  the secret need requires each of its keys.
- Each other variable takes its value from the ConfigMap `<service>-config`, with the variable name as the key. A
  required variable has no `optional` flag. An optional variable has `optional: true`: when the key is not there,
  the service uses the default in its code. The base writes no default.
- A variable with a `*_FILE` form, such as `DATABASE_URL` and `DATABASE_URL_FILE`, gets the environment form only.
  The service refuses the two together. When the service needs one of the two, the pair is a group of one of
  (`one_of`), and `stego env check` fails when the environment file gives none or both. The key of the Secret is
  the one value of the pair in both forms: the base gives it as the environment form, and the Component
  secret-files gives it as the `*_FILE` file. Give the Secret in the environment file, with or without the
  Component, and never the `*_FILE` variable: the base never wires it from the environment file, and the check
  prints a notice for it.
- A secret variable that no secret need gives, such as `PGPASSWORD`, gets no entry.
- A variable that only the migration job reads (`read_by_mode: migrate` in the platform requirements), such as
  `STEGO_MIGRATION_DATABASE_URL`, gets no entry in the Deployment. Only the migration Job takes it, from its own
  Secret `<service>-database-owner`. The Deployment serves, and it never references that Secret. See "The
  migration Job".
- `STEGO_PROBE_CONSOLE` gets no entry, so the domain probes stay off the console. An overlay that wants them on
  the console sets the variable itself.
- A variable that the service refuses at start gets no entry: the `PG` names that the pgx driver reads, the
  `GRPC_` names except the three log settings, `SSL_CERT_FILE` and `SSL_CERT_DIR`. The platform requirements mark
  each of them `refused_at_start: true`, and `stego env check` fails when the environment file gives one a value.
  `GODEBUG` keeps its entry, but the service does not start when it holds a `tls`, `x509` or `http2debug` setting.
- The database connection does not read the files in the home folder: no `~/.pgpass`, no
  `~/.pg_service.conf`, and no `root.crt`, `postgresql.crt` or `postgresql.key` in `~/.postgresql`. Without
  `sslrootcert`, the service verifies the database server against the system CA pool. When the server has a
  certificate from a private CA, put `sslrootcert=<path>` in `DATABASE_URL`, with a path that the overlay mounts
  (`sslmode=verify-full` is also necessary). A deployment that used `~/.postgresql/root.crt` must change to this.

When a component names a secret source that the service does not state, such as a key that its secret need does
not have, `stego validate`, `stego plan` and `stego apply` write a `WARNING` with the variable, the need and the
key, and the base gets no entry for that variable. With `--strict`, each of the three commands refuses such a source,
names each variable, need and key, and writes nothing. Use `--strict` in CI, so that a source that the base does not
wire stops the change. `stego plan --strict` also refuses a branch whose generated files are not those that its
declaration gives, and `stego drift` refuses a generated file that a person changed by hand: run both in CI, as
[the checks of a pull request](../README.md#the-checks-of-a-pull-request) say.

A need name is a Kubernetes name: lower-case letters, digits and `-`, which starts and ends with a letter or a digit,
of at most 63 characters, also after `{service}` and the settings fill it. `stego apply` refuses a need name with a
capital letter or `_`, and names the component and the need. A component can put a setting into a need name with
`{settings.<key>}` only when the setting is text, is not secret, and has an `enum` whose values are each such a
label. The registry refuses a component that puts free text, a number, a secret, a URL or another value that
differs per environment into a need name, and names the placeholder and the setting.

When a required key is not there, the pod does not start. The kubelet does not start the container, and the pod
stays in `CreateContainerConfigError`. The pod event names the Secret or the ConfigMap and the key, for example
`couldn't find key url in Secret orders-test/orders-database`, or `secret "orders-database" not found`. The kubelet
tries again, and the pod starts when the key is there. The process never runs without a required value. Argo CD
shows the Application as Progressing or Degraded.

A new value of a Secret or of the ConfigMap reaches the process only after a restart of the pod, also with the
Component. Use a tool such as Reloader, or a rollout from your secret operator, to restart the pods.

When the platform uses other names, the overlay must patch them. A `namePrefix` or a `nameSuffix` of the overlay
does not rename a Secret that the overlay does not make, such as one that an operator makes on the cluster.

## The migration Job

The schema migration of a release runs in a Kubernetes Job of its own, `deploy/base/migration-job.yaml`. The Job
runs the service binary with the one argument `migrate`. The migration job makes and changes the tables, writes
the authorization schema to SpiceDB, runs the backfills, and then checks the database against the schema manifest.

After the job writes the authorization schema, it waits until SpiceDB serves each definition of the schema to a
check at an older revision. SpiceDB can choose a revision from before the write for a short time after it serves
the new schema: the quantization interval (`--datastore-revision-quantization-interval`, 5 s by default) times the
max staleness percent (`--datastore-revision-quantization-max-staleness-percent`, 0.1 by default), so 0.5 s by
default. A check of a new resource type in that time fails. So the job waits until SpiceDB serves the schema on
probe rounds in a row that span 1 s. If your SpiceDB uses a product of these two flags of more than 1 s, a check of
a new resource type can fail for a short time after the release starts.

### Two database roles

The service uses two kinds of database role:

- The owner role owns the tables and runs the DDL and the backfills. Only the migration Job connects as it, with
  `STEGO_MIGRATION_DATABASE_URL` from the Secret `<service>-database-owner`, key `url`.
- The runtime role, the worker role and the relay role run the DML of the serving process. The Deployment
  connects as them, with `DATABASE_URL`, `STEGO_WORKER_DATABASE_URL` and `STEGO_RELAY_DATABASE_URL` from
  `<service>-database` and `<service>-database-relay`. The runtime role is not the owner role and is no member of
  it: the service does not start when it is.

The role migration makes these roles with no login. [Give the database logins their
passwords](operations.md#give-the-database-logins-their-passwords) tells how the database administrator gives each
one its password.

So the platform makes two Secrets for the database: `<service>-database` with the keys `url` and `worker-url`,
and `<service>-database-owner` with the key `url`. The Deployment, the Component secret-files and their
projections never reference `<service>-database-owner`. `stego apply` refuses a base where they do. The Job
references no Secret that the Deployment takes a variable from.

### The schemas of the database

The migration Job makes each table, index and function in one of these PostgreSQL schemas:

| Schema | What it holds |
|---|---|
| `public` | The tables of the entities that you declare, with their indexes and functions. Nothing else. |
| `stego` | The tables and functions that each service has from the runtime library, such as the tenant list `stego.stego_tenants`, the members, the audit log `stego.audit_event`, the stored answers `stego.idempotency_keys` and the ledger. |
| `stego_<part>` | The records of one part, such as `stego_schema` for the schema changes, `stego_outbox` for the outbox and `stego_files` for the files. |

An entity can thus have the name of a table of the runtime, such as `Lease`.

The owner role owns the schema `stego`. The Job gives `USAGE` on it to the roles of the service only, and `CREATE` to
no role. So a login of your own, such as one for a report, needs `USAGE` on the schema before it can read a table there,
and its SQL must write the schema: `SELECT count(*) FROM stego.audit_event`. No role has the schema in its
`search_path`.

The browser backend has a database of its own, and keeps its session table in `public`.

### Upgrade from a release before the owner Secret

A release before this one read the owner credential from the key `migration-url` of `<service>-database`. To move:

1. Make the Secret `<service>-database-owner` with the key `url`, which holds the value of `migration-url`, for
   example with your secret operator.
2. Deploy the release, and wait until its migration Job completes.
3. Remove the key `migration-url` from `<service>-database`, so that no Secret that the serving pod references
   holds the owner credential:

   ```sh
   kubectl patch secret -n <namespace> <service>-database --type=json -p='[{"op":"remove","path":"/data/migration-url"}]'
   ```

   When an operator makes the Secret, such as the External Secrets Operator or Sealed Secrets, remove the key from
   its source instead, or the operator writes it again.

### What the Job holds

- The name `<service>-migrate-<release>`, where `<release>` is the first ten hex digits of the digest of the schema
  of the release: its migrations, its schema manifest and its runtime version. A new apply cannot change the pod
  template of a Job, so each release that changes the schema gets a Job of a new name. The name is at most 63
  characters, so the service name is at most 44 characters. A release that does not change the schema keeps the
  Job name; see "Plain kubectl".
- The annotations `argocd.argoproj.io/hook: PreSync`,
  `argocd.argoproj.io/hook-delete-policy: BeforeHookCreation,HookSucceeded` and `argocd.argoproj.io/sync-wave: "0"`.
  Plain Kubernetes ignores them.
- `backoffLimit: 2`, `activeDeadlineSeconds: 7200` (two hours: the schema steps have 10 minutes and the backfills
  one hour) and `ttlSecondsAfterFinished: 600`. Kubernetes deletes a finished Job after ten minutes. Read the logs of
  an older Job in the logging of the cluster.
- `restartPolicy: Never`, no service account token, and the default service account of the namespace. Argo CD runs
  the PreSync hook before it syncs the service account of the base, so the Job cannot use that account. When the
  image needs a pull secret, give it to the default service account, or patch the Job in the overlay.
- The pod security of the Deployment: non-root, the seccomp profile `RuntimeDefault`, no privilege escalation, every
  capability dropped, a read-only root file system and the emptyDir `/tmp`. It sets no `fsGroup`, for the same
  reason as the Deployment. The Component fs-group sets one on a cluster other than OpenShift (see "Secrets as
  files").
- On the Job, the labels `app.kubernetes.io/name: <service>`, `app.kubernetes.io/part-of: <service>` and
  `app.kubernetes.io/component: migration`. They do not change between releases, so one selector finds the Job of
  any release. On its pods, only `app.kubernetes.io/part-of` and `app.kubernetes.io/component`, with no
  `app.kubernetes.io/name`, so that the selectors of the Deployment and the Service never take a pod of the Job.
- An `env` entry, names only, for each variable that is not secret, from the ConfigMap `<service>-config`, as in
  the Deployment, and `STEGO_MIGRATION_DATABASE_URL` from `<service>-database-owner`. It has no credential of a
  serving role, and no path of a secret file except `STEGO_SPICEDB_KEY_FILE`, the key that the Job uses to write
  the authorization schema.

The image of the Job is the image of the base, so the `images` entry of the overlay sets its digest too.

### When the Job fails

A Job that fails writes one failure record, a JSON line with the event `service.failed`, to its error output. The
record never holds the error text. From runtime v0.195.0 (rest-crud 3.261.0, rpc-service and browser-service
1.261.0) the record has the one form of the lines of the runtime (see [Read the logs](operations.md#read-the-logs)):
its fields are under `attributes`, each with the prefix `stego.`, such as `stego.stage`, and a list, such as the
modes, is one string with its names joined by commas. Before, the fields were at the top level. It gives:

- `stage`: the step that failed, such as `migrate.ledger_check` or `migrate.authorization_schema`.
- `cause`: a fixed class of the cause, when the Job knows one. For the database, the class of its SQLSTATE, such as
  `lock_timeout`, `authentication_failed`, `database_starting`, or `crash_shutdown` after a restart of the
  database server, with the SQLSTATE in `sqlstate`. For the network or a file, a class such as
  `connection_refused`, `connection_closed` (the connection ended in the middle of a message), `name_not_resolved`,
  `timeout` or `file_not_found`. For a call to SpiceDB, the class of its gRPC status code: `unavailable` (SpiceDB is
  not there or refused the connection), `timeout`, `canceled`, `authentication_failed` (the key is wrong),
  `permission_denied`, `insufficient_resources`, `precondition_failed`, `invalid_argument`, `not_found`,
  `unimplemented`, or `provider_error` for another code. A refusal of SpiceDB (`invalid_argument` or
  `precondition_failed`) adds the fixed class of its reason after a period (runtime v0.187.0):
  `invalid_argument.relationships_exist` for a schema that removes a definition or a relation that still has
  relationships, or the reason of the SpiceDB API, such as `invalid_argument.schema_type_error`. Remove the
  relationships first, or keep the definition for one more release. For a check that refused the step, `refused`.
- `fault`, `object` and `remedy`: for a refused check, its fault class, the object and what to do, such as
  `migration_ledger.digest` with `stego_schema.migrations` at the stage `migrate.ledger_check`, or
  `schema_change.seal_pending` with `stego_schema.seals` at the stage `migrate.tables`. The line
  `migrate: the step is refused` before the record, a JSON line with the event name `migrate.step.refused`, names
  the migration or the change in its message, after `migrate: the step is refused: `. From runtime v0.189.0 these
  steps give a fault, an object and a remedy too:

  | Stage | Fault | Object | When |
  |---|---|---|---|
  | `migrate.open` | `database.connection` | `database` | The job cannot open the database, such as with the cause `connection_refused`. |
  | `migrate.runtime_schema` | `runtime_schema.not_moved` | the first table | The database is of a release that had the tables of stego in `public` (cause `refused`, ST-SUP-RP14-LC29). The Job changed nothing. See [Move the tables of stego to their own schema](upgrade.md#move-the-tables-of-stego-to-their-own-schema), also for the next row. |
  | `migrate.runtime_schema`, `migrate.runtime_schema_move` | `runtime_schema.release_running`, `runtime_schema.unknown_table`, `runtime_schema.two_places`, `runtime_schema.not_granted`, `runtime_schema.foreign_owner` | the table, the schema or `stego_schema.releases` | The Job cannot move the tables, or cannot tell what a table is (cause `refused`). |
  | `migrate.authorization_schema`, `migrate.authorization_schema_again` | `spicedb.connection` | `spicedb` | The job cannot reach SpiceDB, such as with the cause `unavailable`. |
  | `migrate.authorization_schema`, `migrate.authorization_schema_again` | `spicedb.schema_refused` | `spicedb` | SpiceDB refuses the schema, such as with the cause `invalid_argument.relationships_exist`. |
  | `migrate.authorization_schema`, `migrate.authorization_schema_again` | `spicedb.schema_owner` | `spicedb` | The SpiceDB belongs to another service, so the Job wrote nothing to it (cause `refused`, ST-SUP-RP14-LC21). The line `migrate.step.refused` gives the ID of the other service. See [One SpiceDB for each service](operations.md#one-spicedb-for-each-service). |
  | `migrate.authorization_schema_served` | `spicedb.schema_not_served` | `spicedb` | SpiceDB does not serve each definition before the time limit of the job. |
  | `migrate.authorization_schema_read_back` | `spicedb.schema_read_back` | `spicedb` | After the write, SpiceDB serves another schema than the schema of the release, such as one that another job or an operator wrote at the same time (runtime v0.209.0, a service that declares `creates_with_children`, ST-SUP-RP10-LC59). |
  | `migrate.tables` | `schema_change.unique_duplicates` | the unique index | Two or more rows hold one value of the key of a unique step (cause `constraint_violation`, SQLSTATE 23505). |
  | `migrate.tables` | - | - | A step drops a file field, or an entity with one, while a file of it is left (SQLSTATE 23001). The message of the database names the field. Delete these rows with the release before, or keep the field (see [Change a file field](files.md#change-a-file-field)). |
  | `migrate.tables` | `schema_change.foreign_key_broken` | the foreign key | A row breaks the key of a `within` step or of a `tree` step (SQLSTATE 23503). |
  | `migrate.tables` | `schema_change.removals_pending` | `stego_schema.releases` | The contract step of an `unfollows` finds deleted rows that the worker did not delete yet (cause `refused`, ST-SUP-RC01-OC61). See [Unfollows steps](schema-changes.md#unfollows-steps). |
  | `migrate.tables` | `schema_change.tree_broken` | the table | Rows of the table of a `tree` step name their parents in a circle, or are deeper than the `max_depth` of the tree (cause `refused`, ST-SUP-RC01-OC59). |
  | `migrate.tables` | `schema_change.rows_marked` | the table | An `untrash` or `unarchive` step finds rows of a tenant that are still in the trash or in the archive (cause `refused`, ST-SUP-RC01-OC60). The message gives how many. Bring these rows back or remove them with the release before, then run the job again. |

### A start that waits and a start that stops

A start stops only when a person must repair something. When a part that it needs is away and can come back alone,
the process stays alive and waits.

While a process waits:

- `/livez` answers 200, so the kubelet does not restart the pod. `/readyz` and `/readyz/modes` answer 503 with the
  fixed text `not ready: the service starts`, so the pod gets no traffic. Each other route answers 503 with
  `Retry-After`, and no handler of the service runs. The port of a gRPC server is not open yet.
- The process tries again without end. The wait before a try is a random time up to a limit, which grows from
  250 ms to 5 s. The process is ready some seconds after the part is back.
- The log holds the line `service.start.waiting` for the first failed try, and then at most one line in a minute
  for each fault class and object. It gives the stage, the fault, the object, the remedy, the cause, the count of
  the tries and the time to the next try. The line `service.start.wait_ended` tells the end of the wait.
- `SIGTERM` ends the process at once with the exit code 0.

A process of `grpc-processes` and a process of the `controller` component wait in the same way. The code of the
application opens their database there, so they wait when `Open` or the callback gives the error of a connection, a host
name, a time limit or a server that starts, as it is or wrapped with `%w`, and they stop for each error that they do not
know. A controller process waits only until a controller was ready for the first time: after that, an error of the
callback ends it, and Kubernetes starts it again. A process that stops writes one line, `rpc.process.failed` or
`controller.process.failed`, with the stage, such as `process.open`, and the fault, the object, the remedy and the cause
when the error names them.

| The start waits for | Fault | Object |
|---|---|---|
| The database, the worker database or the relay database: a connection that is refused, reset or closed, or that gets no answer in 10 s; a server that starts, stops or restarts (57P03, 57P01, 57P02); a server with no free connection (53300) | `database.connection` | `database`, `worker_database`, `relay_database` |
| A host name of a database that does not resolve | `database.host` | the same |
| SpiceDB that does not answer or does not serve | `spicedb.connection` | `spicedb` |
| The key document or the discovery document of the issuer: a network fault, a time limit, a status of 500 or more other than 501, or 429 | `authn.keys.load`, `authn.discovery` | `key_document_url`, `discovery_document` |
| The migration Job of the release | `migration.pending` | `migration_ledger` |
| The migration Job of a browser service, which makes the session table | `table` with the cause `table_missing` | `public.stego_browser_sessions` |

Each other fault stops the start with the failure record. A fault that the process does not know stops it too. A
fault of the declaration is found before a release (see "Check the start before a release"). The
classes of a database that stops the start are:

| Fault | Cause | When |
|---|---|---|
| `database.authentication` | `authentication_failed` | The database refuses the login: a wrong user or password (SQLSTATE class 28). |
| `database.not_found` | `database_not_found` | The server has no database with the name of the connection string (3D000). |
| `database.certificate` | `certificate_refused` | The certificate of the server does not verify. |
| `database.runtime_role` | `refused` | The login is not a runtime role. |
| `database.settings` | `invalid_setting` | The connection string is refused before a connection. |
| `database.connection` | the class of the SQLSTATE, such as `protocol_violation` (08P01) | Each other refusal of the server. |

The object names the login: `database`, `worker_database` or `relay_database`. A setting that a process refuses
gives the fault `setting`, the variable in lower case as the object, and a remedy that names the variable and what it
must hold, also for `PORT`, `STEGO_MODE`, `STEGO_LOG_LEVEL`, the `OTEL_` variables and a variable of a library, such
as `PGHOST` (exit code 2). A port that another process holds gives the fault `http.listen` and the object `port`.

A browser service waits in the same way: for its database, for its session table, and for the discovery document of
its issuer. The line of the wait gives the stage `database.ping`, `database.schema`, `database.access`,
`browser.session_schema` or `browser.discovery`. No session route answers before the service is built. The migration
Job does not wait: it has its own retry. These faults stop a browser service at once:

| Fault | Object | Cause | When |
|---|---|---|---|
| `table`, `column`, `constraint`, `index` | the table, the column, the constraint or the index | none | The session table is there and differs from that of the release. A view or a sequence with its name is such a table. |
| `table` | `public.stego_browser_sessions` | `version_not_supported` | The server is not PostgreSQL 16, 17 or 18. |
| `owner`, `login`, `grant` | `public.stego_browser_sessions` | none | A role of the database fails the check, also when the session table is not there yet. |
| `authn.discovery` | `discovery_document` | `certificate_refused` | The certificate of the issuer does not verify. |
| `authn.discovery` | `discovery_document` | `refused` | The issuer answers with another status than 200, 429 or 5xx, with 501, or with a redirect; or its document is not JSON, names another issuer, lacks an HTTPS endpoint or S256 PKCE, or has no logout endpoint that `logout_scope: identity_provider` can use. |
| `browser.settings` | the variable in lower case | none | A setting of the browser backend is refused, such as the client ID, the file of the client secret or the CA file of the issuer. |

From runtime v0.192.0 two more refusals of a start give a fault, an object, a remedy and a cause in the record
(walkthrough 24). Before, they gave the stage alone, such as `component.stego-runtime.constructor[0]`, and the reason
was only on a separate log line:

| Stage | Fault | Object | Cause | When |
|---|---|---|---|---|
| `service.start.spicedb` | `spicedb.connection` | `spicedb` | `unavailable`, `timeout` or another class of the gRPC status code, or `not_serving` | The start cannot reach SpiceDB in 10 s, or SpiceDB answers that it does not serve: the start waits. The fault is the fault of the migration Job for the same cause. |
| `service.start.spicedb` | `spicedb.key` | `spicedb` | `authentication_failed` or `permission_denied` | SpiceDB refuses the preshared key of `STEGO_SPICEDB_KEY_FILE`. |
| `service.start.spicedb` | `spicedb.certificate` | `spicedb` | `certificate_refused` | The certificate of SpiceDB does not verify. |
| `service.start.spicedb` | `spicedb.settings` | `spicedb` | `invalid_setting` | `STEGO_SPICEDB_ENDPOINT` or `STEGO_SPICEDB_KEY_FILE` gives no value. |
| `service.start.setting.spicedb-authz.STEGO_SPICEDB_CA_FILE` | `setting` (from runtime v0.214.0; before, none) | `stego_spicedb_ca_file` (before, none) | none | From runtime v0.214.0 the record of each refused setting gives the fault `setting`, the variable in lower case as the object, and a remedy that names the setting and what is wrong with it, such as `the setting STEGO_SPICEDB_CA_FILE names a file that holds no PEM certificate: correct it, then start the process again`. The migration Job gives the same fault, object and remedy at the stage `migrate.settings`. Before, the record gave the stage only (walkthrough 29, CA-CAUSE). From runtime v0.203.0 (rest-crud 3.271.0, rpc-service and browser-service 1.271.0): the file of `STEGO_SPICEDB_CA_FILE` is not there, is not a regular file, is larger than the limit of a setting file, holds no PEM certificate, or has a mode that gives other users access or the group write access (such as 0644). A value together with `STEGO_SPICEDB_INSECURE_LOOPBACK=1` is refused too. See [Trust a SpiceDB that a private CA signs](#trust-a-spicedb-that-a-private-ca-signs). |
| `service.start.migration` | `migration.pending` | `migration_ledger` | `ledger_missing`, `ledger_not_granted` or `migration_missing` | The ledger is not there, the runtime role may not read it, or it does not hold a migration of the release: the start waits. Run the migration Job of the release. |
| `service.start.migration` | `migration.changed` | `migration_ledger` | `digest_changed` | The ledger holds another body of a migration of the release. |

None of these fields holds an endpoint, a key, a migration name or a digest. The log line before the record still
names the migration.

From browser-backend 4.15.0 (browser-service 1.261.0) (walkthrough 25, P3-11) the failure record of a browser service gives a fault, an
object, a remedy and a cause, as the record of an api does:

| Stage | Fault | Object | Cause | When |
|---|---|---|---|---|
| `database.access` (migration Job) | `database.connection` | `database` | the class of the SQLSTATE, such as `authentication_failed` with `stego.sqlstate` `28P01`, or of the network, such as `connection_refused`; else `connection_failed` | The Job cannot open the owner connection of `STEGO_MIGRATION_DATABASE_URL`, or cannot read the owner login. |
| `service.start.setting.browser-backend.<variable>` (migration Job) | `database.settings` | `database` | `invalid_setting` | `STEGO_MIGRATION_DATABASE_URL`, its `_FILE` form or `STEGO_RUNTIME_DATABASE_ROLE` is refused. |
| `database.open`, `database.ping` (pod) | `database.connection`, or a class of [the table above](#a-start-that-waits-and-a-start-that-stops) | `database` | the class of the SQLSTATE or of the network, else `connection_failed` | The pool of the pod does not open, or the database refuses the ping. The pod waits while the database is away. |

The remedy is a fixed text. No field holds a connection string, a password, a login name or the text of the error.
A refused schema check keeps the stage `database.schema` and its fault class, such as `table` or `grant`. A database
that goes away during the check gives the stage `database.access` and a `database.` class, and the pod waits.

For example, a Job whose SpiceDB refused the connection writes
`{"timestamp":"2026-11-22T07:20:01.000000000Z","severity":"ERROR","service.name":"orders","event.name":"service.failed","message":"Service failed","attributes":{"stego.stage":"migrate.authorization_schema","stego.fault":"spicedb.connection","stego.object":"spicedb","stego.remedy":"the migration job cannot reach SpiceDB: ...","stego.cause":"unavailable"}}`.

A start whose key source the key set refused gives the stage
`service.start.authn.keys`, or `service.start.authn.discovery` for the
discovery document of the issuer, with the fault `authn.keys.load` (the URL
of the key document), `authn.keys.file`, `authn.keys.pem`,
`authn.keys.document` or `authn.discovery`, the object and a remedy. None of
them holds a key, a URL or a path.

### With Argo CD

Argo CD runs the Job as a PreSync hook: before it syncs the Deployment, it deletes the Job of the sync before
(`BeforeHookCreation`), runs the Job, and syncs the rest only when the Job passed. A Job that passed is deleted
(`HookSucceeded`). A Job that failed stops the sync, and stays until the next sync or its time to live, so that you
can read its logs.

The Job runs in the PreSync phase, in the sync wave `0`, before Argo CD syncs the other resources of the
Application. So the Secret `<service>-database-owner`, the Secret `<service>-spicedb` and the ConfigMap
`<service>-config` (or the resource that makes each of them, such as an ExternalSecret) must be on the cluster
before the Job, outside the Sync phase. Do one of these:

- Make them in a separate Application that syncs before the service, for example an Application of the
  platform's secrets.
- Make them in the overlay as PreSync resources of an earlier wave, with the annotations
  `argocd.argoproj.io/hook: PreSync` and `argocd.argoproj.io/sync-wave: "-1"`, and no hook delete policy, so that
  Argo CD keeps them.

If the overlay makes them as normal resources, the first sync waits on the Job until its time limit, because the
pod of the Job cannot start without them (`CreateContainerConfigError`, or `FailedMount` with the Component).

### Plain kubectl

`kubectl apply -k <overlay>` makes the Job and the Deployment at the same time, and nothing runs the Job first.
Deploy each release with these two commands, in this order:

```sh
kubectl delete job -n <namespace> -l app.kubernetes.io/component=migration,app.kubernetes.io/name=<service> --ignore-not-found
kubectl apply -k <overlay>
```

The first command deletes the migration Job of the release before, if Kubernetes did not delete it yet. Without
it, a release that does not change the schema keeps the name of the Job but gets a new image, and the apply fails
with an error such as:

```text
The Job "orders-migrate-0123456789" is invalid: spec.template: Invalid value: ...: field is immutable
```

Kubernetes does not change the pod template of a Job that exists. The fix is the first command and then the apply
again: the Job of the release before has finished its work, because the pods of that release started only after
it did (see the start check below). A Job finishes within two hours, so do not delete a Job while it runs; `kubectl get job -n <namespace> -l
app.kubernetes.io/component=migration,app.kubernetes.io/name=<service>` shows its state.

The serving process checks the order at start: it reads the migration ledger `stego_schema.migrations`, and when
the ledger does not hold the last migration of its release, the process waits, alive and not ready, with the stage
`service.start.migration` and a line that says to run the migration Job of the release and to wait until it
completes. It reads the ledger again until the Job is done, and then starts. The process stops at the stage `service.start.migration` when the ledger holds another
digest of the body of a migration of its release: the error line names the migration and the two digests. The body of
an applied migration never changes, and nothing repairs a digest. The migration Job refuses the same database at its
ledger check, with the same fault. `stego plan`, `stego apply` and `stego compat` refuse such a release before it is
made (ST-GEN-INV38): keep the body, and bring the change in a new schema step. One other body passes the Job, the start
check and these commands: the body of the expand step of a seal, or of a step after it, that postgres-adapter 6.14.0 to
6.20.0 wrote with the functions of the seal checkpoints in it. The release registers the digest of that body as an earlier
digest of the same migration, so a database of such a release upgrades with no change. When the ledger is not the history
of the release, such as a shared preview database that ran the build of a branch whose schema steps took other numbers
before the merge, the Job stops at the stage `migrate.ledger_check` and logs a line that names the ledger row, the
migration and the remedy: restore a backup made before the other build, or make the database again. To wait in a script, after the two commands:

`stego compat` exits 2 with a cause class, and never says `No fault`, when it cannot run the checks of `stego validate` for a cause other than the registry (see [stego compat](compat.md)).

```sh
kubectl wait -n <namespace> --for=condition=complete job -l app.kubernetes.io/component=migration,app.kubernetes.io/name=<service> --timeout=2h
kubectl rollout status -n <namespace> deployment/<service>
```

A database whose ledger holds the migration of the release, but that does not hold the schema manifest, still
starts, with an alert for each fault. The migration Job refuses such a database.

A database whose server encoding is not UTF8, such as SQL_ASCII, does not start, and the migration Job refuses
it: the error names the encoding (`manifest.ErrEncoding`, from runtime v0.236.0). STEGO reads and writes text as
Unicode. Make the database with `CREATE DATABASE <name> ENCODING 'UTF8' TEMPLATE template0`, or the server with
`initdb --encoding=UTF8`.

### In local tests

The local tests run the migrate mode directly against the local PostgreSQL stand-in, with no pod, and prove the
manifest of the Job with the kustomize library. To run the migration of a service by hand, run the binary with
`migrate` and the variables of the Job, for example
`STEGO_MIGRATION_DATABASE_URL=... STEGO_SPICEDB_ENDPOINT=... STEGO_SPICEDB_KEY_FILE=... ./service migrate`.

## Check the start before a release

A pod whose service stops at its start restarts again and again. The start check finds such a service before a
release. Run the service binary with the one argument `check`, beside `migrate`:

`./service check`

It reads no setting: a process that has variables in its environment starts itself again with none. Only the package
initialisation runs before that. So when its failure record gives no reason, run `env -i ./service check`, which gives it.

The check makes each part of the start that comes from the declaration, the generated code and the fills: the verifier
of the tokens, the schema manifest, the entities of the commands, the collections and the workers, the queries, the
outbox queue and all its destinations, the consumers, the tickers, the steps of the migration job, the constructors of
the fills and the routes. It reads no setting, opens no connection and no listener, and ends in less than a second. A
sound service gives the exit status 0. Any other service gives the exit status 1 and one failure record on the error
output, a JSON line with the event `service.failed`. Other lines, such as `telemetry.runtime.started`, are no fault.
The record gives:

- `stego.stage`: the stage of the start, such as `service.run`, or `process.init` for the package initialisation,
  which runs before each other stage.
- `stego.fault` and `stego.object`: the part of the declaration, such as `declaration.destinations`, and the generated
  name, such as `outbox_worker` or `order.place`. The fault `panic` is a panic of a fill or of the generated code.
- `stego.reason`: the reason, such as the text of a panic. Only a process with no variable in its environment
  gives it, as the check is, so the record never holds a value of a setting.
- `stego.remedy`: what to do.

These run the check:

| Where | When the service would stop |
|---|---|
| `stego apply` | It builds the generated code from the module cache of the host, with no network. The code stays written, and the command fails with the reason. An apply that changes nothing runs the check too. When the service cannot be built there, such as before the first `stego deps`, the command passes, and one NOTE line says that the check did not run and why. The first build of a service takes up to some minutes, and a later one some seconds. |
| `stego build` | It fails with the reason and writes no result. |
| The build of the `Containerfile`, such as on Konflux | The build fails, with the failure record in its log. |

`stego apply` and `stego build` run code that STEGO did not write: the fills and each Go module of the service. A module
with bad code can steal a key or change a file. So on Linux the check runs the executable with no environment, in a root
folder that holds the executable alone, with a user, a network, a process and an IPC namespace of its own. It has no file
of the user, no network, no agent, no terminal and no process of the host, and each of its processes ends with the check.

A host that is not Linux, and a host that refuses these namespaces, as many containers and some CI machines do, does not
run the check. One NOTE line says so, and the build of the `Containerfile` still runs it. To run it there all the same,
give `--check-start-unconfined` to `stego apply` or `stego build`. The code then has all rights of your user: it can read,
change and delete your files, use your keys, your agents and the network, and read the environment of stego. On a host
that is not Linux, a process that it starts can go on after the check. Use the argument only in a job that holds no secret.

Give a CI job that runs `stego build` no signing key and no token that can publish: sign and publish in another job, which
takes the result by its digest, as `.github/workflows/application-build.yml` does.

The build of the `Containerfile` runs the check as the user 65532, after the build and in an instruction of its own. That
user owns no file of the build stage, so the check cannot change what goes into the image. It has the network of the image
build: build with the network off.

The check makes the HTTP service and the gRPC service of a declaration. The binary of a browser-service takes the
argument too, but only its package initialisation is checked. The processes of `grpc-processes` and the workloads of
`controller` have a main of their own and do not take the argument.

The check opens no database, so it cannot find a schema that PostgreSQL or SpiceDB refuses. Run the migration job on a
new empty database before a release too: the CI file that STEGO writes only calls the shared pipeline of the platform,
so the platform adds this step there. In a checkout of STEGO, `scripts/check-application-start.py` does both steps, as
`.github/workflows/application-build.yml` does for the example `user-management`: it runs the check, starts a
PostgreSQL and a SpiceDB container by their digests, and runs `migrate` on them:

```
python3 scripts/check-application-start.py --application <file> --project <folder> \
  --postgres postgres@sha256:<digest> --spicedb authzed/spicedb@sha256:<digest>
```

## Size the PostgreSQL server

Each process of a service keeps pools of database connections of its own.
`STEGO_DATABASE_MAX_OPEN_CONNECTIONS` (16 when it has no value) bounds each
pool that reads the setting: the main pool, the audit pool, the pool of the
worker role (with the lower limit W below) and the pool of the relay role.
The pool of the charges of counted values does not read it: it is always 4.
At the defaults, one process can open at most:

| Process | Pools | Most connections |
|---|---|---|
| api pod (`--mode=api`) | the main pool (16), the audit pool (16) and the pool of the charges of counted values (4) | 36 |
| worker pod (`--mode=worker`, `--mode=controller`) | the three pools of the api pod, the pool of the worker role and the pool of the relay role (16) | 36 + W + 16; 68 when W is 16 |
| migration Job | the owner connection and the connections of its steps | a few |

W is the pool of the worker role. It is the larger of
`STEGO_DATABASE_MAX_OPEN_CONNECTIONS` and S + 2, where S is the claim slots:
the larger of the concurrency of the outbox worker (4) and the count of its
destinations, plus one slot for each Kafka inbox (each declared
subscription). Each slot holds one connection, and the claims and the purge
timer hold one more each. For example, a worker that consumes five topics
and has three destinations has S = 4 + 5 = 9 and W = 16. With
`STEGO_DATABASE_MAX_OPEN_CONNECTIONS` 4, the same worker has W = 11, not 4.

The authz relay asks for eight claim slots, so that the tuples of a burst go
to SpiceDB together. The slots past its part of S are extra slots. They use
only the connections of W that are free after S + 2, so they never make W
larger. With three destinations and no Kafka inbox, the relay gets all eight
when W is 13 or more, as with the default of 16. With
`STEGO_DATABASE_MAX_OPEN_CONNECTIONS` 4, W is 6 and there is no extra slot, so
the relay lands tuples from its own slots only. If new rows of such a
service become readable too slowly under load, set the value to 13 for the
worker Deployment, after you size the server for it. An extra slot sleeps
while there is no tuple to land.

To count the destinations of the outbox worker, count each of these that
the service has (walkthrough 27, D-PS):

- `audit-sink`, when the service has the audit-log component.
- `authz`, when the service binds authorization.
- `kafka`, when the service has the kafka-producer component.
- `rest-api.after-slots`, when the service has the rest-api component, also
  when no collection binds an after slot.
- One destination for each topic that a declared worker consumes
  (`trigger: consumes`).

A service with four destinations or fewer has S = 4 + the Kafka inboxes,
because the concurrency of the outbox worker is 4.

A pool opens a connection only when it needs one, so an idle service holds
fewer. But a burst, a slow database or a restart of many pods at the same
time can fill each pool. A PostgreSQL server that cannot take a connection
refuses it with SQLSTATE 53300 (`too_many_connections`). A server that has
too little memory for its connections can be stopped by the kernel: in
walkthrough 25, a PostgreSQL with a limit of 768 MiB was killed three times
when 34 to 38 processes of STEGO started, with about 86 connections.

Size the server for the most connections, not for the mean:

1. Add the most connections of each pod of each service that uses the
   server, at the replicas of the rollout (the old and the new pods run
   together), and add the migration Jobs and your own tools. For example, 3
   services with 2 api pods and 1 worker pod each: 3 x (2 x 36 + 68) = 420.
2. Set `max_connections` of PostgreSQL to that sum plus
   `superuser_reserved_connections` (3 by default). Or lower
   `STEGO_DATABASE_MAX_OPEN_CONNECTIONS` in `<service>-config` until the sum
   fits the server. A pool of 4 to 8 is enough for a small service; the pool
   of the worker role keeps at least the concurrency of the outbox worker
   + 2.
3. Give the server memory for `shared_buffers` and for each connection.
   Each connection is one server process. An idle process takes some MiB.
   A statement takes up to `work_mem` more for each sort or hash while it
   runs. A safe start value: `shared_buffers` 25% of the memory of the
   server, and about 10 MiB for each connection of `max_connections`. This
   value assumes that each connection runs a statement at the same time.
4. Watch the count of connections (`pg_stat_activity`), the memory of the
   server and the 53300 refusals while you change the replicas.

The sum of step 1 is a ceiling: each pool at its limit at one time. Most
connections are idle most of the time. In walkthrough 26, four PostgreSQL 17
servers of 768 MiB each (`shared_buffers` 192 MB, `max_connections` 200)
served five services each through a rollout of 20 services, with
`STEGO_DATABASE_MAX_OPEN_CONNECTIONS` 3. Each server held 53 to 71
connections and used 218 to 331 MiB. No server was killed and none
refused a connection with 53300. The rule of step 3 asked 2.2 to 2.6 GiB for
each server. Thus an idle connection takes much less than 10 MiB, and the
rule is a bound for the worst case, not a measure. Walkthrough 25 shows the
other side: a server of 768 MiB was killed when about 86 connections started
together and ran statements.

When the server cannot get the memory of the rule:

- Lower `STEGO_DATABASE_MAX_OPEN_CONNECTIONS` first, so that the sum of
  step 1 drops. This is the only bound that STEGO holds.
- Keep `max_connections` at the sum of step 1, so that a burst gets 53300,
  which a service answers 503 with Retry-After, and the kernel does not stop
  the server.
- Keep `work_mem` small (the default, 4 MB), because each sort or hash of
  each active statement can take it.
- Measure the server at the peak of a rollout: the count of
  `pg_stat_activity` by `state`, and the memory of the server or its
  container. Keep free memory for the count of active statements times
  `work_mem`.

### The connections of one tenant

A tenant that is alone uses the whole main pool of a process. While another
tenant is active, the requests of one tenant hold at most three quarters of it:
12 connections of a pool of 16. The rest stays free for the others. A tenant is
active while a request of it runs or waits, and for 5 minutes after its last
one. Each process decides this for itself.

The process ends no request to take a connection back. So the first request of
a tenant that comes back can wait until a running one ends, and it is the first
to get that connection. A request that gets none waits in the line of its
tenant, at most 5 seconds, and then gets 503 with `Retry-After: 1`. The process
then writes the warn line `database.share.busy`, at most one in each 10 seconds.

`STEGO_DATABASE_TENANT_CONNECTIONS` changes the 12, from 1 to the size of
the pool. For a service with one large tenant, set it higher or raise the pool.
The size of the pool shares nothing. The process does not start with a value
over the size of the pool. A service with `tenancy: {kind: single}` has no
such part. Workers, the check of the tenant and the audit take their
connections outside it.

## Secrets as files

The Component `deploy/components/secret-files/` gives each secret to the service as a file, in place of an
environment variable. A file does not go to child processes, logs or process dumps. Kubernetes writes a new value
of the Secret to the file in place, but the service reads each file once at start, so a new value reaches the
process only after a restart of the pod, as with an environment variable. List the Component in the overlay, next to the base, at the same commit:

```yaml
resources:
  - https://git.example/orders.git//deploy/base?ref=0123456789abcdef0123456789abcdef01234567
components:
  - https://git.example/orders.git//deploy/components/secret-files?ref=0123456789abcdef0123456789abcdef01234567
```

The Component has two patches of the Deployment and, when the base has a migration Job, two patches of the Job.
The forms are exclusive, so the first patch removes the
environment entry of each secret variable, and of each path variable that names the file of a secret. The second
patch then:

- mounts each Secret read-only at `/var/run/secrets/stego/<secret>`, with no `subPath`, and with the mode 0400,
  with only the keys that the switched variables read;
- sets the `*_FILE` variable, or the path variable, to the path of the file of its key, for example
  `DATABASE_URL_FILE=/var/run/secrets/stego/orders-database/url`.

The files have the mode 0400 and the owner root, so that no other user can read them. The process runs as a user
that is not root, so the pod must have an `fsGroup`: Kubernetes then gives the files to that group with read
access. The restricted-v2 SCC of OpenShift gives each namespace its own `fsGroup` range, sets an `fsGroup` from it
on each pod, and refuses a pod that sets one outside the range. So the base sets none:

- On OpenShift, list only `secret-files`. Never list `fs-group`: the SCC refuses its pods.
- On a cluster other than OpenShift, list `fs-group` with `secret-files`. It sets the pod `fsGroup` 65532, the user
  and the group of the image, on the Deployment and on the migration Job, and it changes nothing else:

  ```yaml
  components:
    - https://git.example/orders.git//deploy/components/secret-files?ref=0123456789abcdef0123456789abcdef01234567
    - https://git.example/orders.git//deploy/components/fs-group?ref=0123456789abcdef0123456789abcdef01234567
  ```

  Without it, or another `fsGroup` from the overlay, the process cannot read the files and does not start.

Do not widen the mode of the files, and do not run the process as root.

The Component switches only the variables that state a secret source. In the Job, it switches only the owner
credential and the key of SpiceDB. With the shipped registry, these are:

| Variable that the Component sets | Environment entry that it removes | Secret and key |
|---|---|---|
| `DATABASE_URL_FILE` | `DATABASE_URL` | `<service>-database`, `url` |
| `STEGO_MIGRATION_DATABASE_URL_FILE` (the Job only) | `STEGO_MIGRATION_DATABASE_URL` | `<service>-database-owner`, `url` |
| `STEGO_WORKER_DATABASE_URL_FILE` | `STEGO_WORKER_DATABASE_URL` | `<service>-database`, `worker-url` |
| `STEGO_RELAY_DATABASE_URL_FILE` | `STEGO_RELAY_DATABASE_URL` | `<service>-database-relay`, `url` |
| `STEGO_SPICEDB_KEY_FILE` (the Deployment and the Job) | `STEGO_SPICEDB_KEY_FILE` | `<service>-spicedb`, `preshared-key` |
| `STEGO_QUERY_CURSOR_KEY_FILE` | `STEGO_QUERY_CURSOR_KEY_FILE` | `<service>-query-cursor`, `key` |
| `STEGO_SECRET_KEY_RING_FILE` (the Deployments only, for a service with a `secret` field, readable or compare-only, or a `pii` field) | `STEGO_SECRET_KEY_RING_FILE` | `<service>-secret-key-ring`, `key-ring` |
| `STEGO_HTTP_TLS_CERT`, `STEGO_HTTP_TLS_KEY` | the same | `<service>-tls`, `tls-crt` and `tls-key` (browser-backend) |
| `STEGO_BROWSER_CLIENT_SECRET_FILE`, `STEGO_BROWSER_SESSION_KEY_FILE` | the same | `<service>-browser`, `client-secret` and `session-keys` |
| `STEGO_GRPC_TLS_CERT`, `STEGO_GRPC_TLS_KEY` (the api Deployment only, from grpc-application 2.4.0) | the same | `<service>-grpc-tls`, `tls-crt` and `tls-key` |
| `STEGO_KAFKA_PASSWORD_FILE`, `STEGO_KAFKA_CA_FILE` (the worker Deployment only) | the same | `<service>-kafka-client`, `password` and `ca-crt` (kafka-producer, kafka-consumer) |

The Component writes a row only when the service has that variable and states that secret need. It does not
switch a credential file that has no secret source, such as `STEGO_KAFKA_TOKEN_FILE`,
`STEGO_KAFKA_CLIENT_CERT_FILE`, `STEGO_AUDIT_SINK_TOKEN_FILE` or `STEGO_OTEL_TOKEN_FILE`: the base wires its path
from the ConfigMap, and the overlay mounts the file.

A service with `kafka-producer` or `kafka-consumer` states the secret need `<service>-kafka-client` with the keys
`password`, the SCRAM-SHA-512 password of the service's Kafka user, and `ca-crt`, the PEM certificate authorities of
the brokers. Only the worker mode reads them, so only the worker Deployment references the Secret, and the API pod
holds no Kafka credential. `stego env check` refuses an environment file that does not supply this Secret. Set
`STEGO_KAFKA_SASL_MECHANISM=SCRAM-SHA-512` and `STEGO_KAFKA_USERNAME` in the ConfigMap. A cluster that uses mutual
TLS or OAUTHBEARER in place of SCRAM must not set a password file, because the worker does not start with a password
file and no SCRAM mechanism. In the overlay, remove the entry `STEGO_KAFKA_PASSWORD_FILE` and the item `password`
from the worker patch of the Component, and mount the client certificate or the token file. Do not put a
placeholder password in the Secret to satisfy the check: a stored value that no process should read is a credential
that can leak, and the worker refuses it at start. `stego env check` still names the key `password` of the secret
need; accept that one finding for such a cluster.

Use the Component `secret-files` in each production overlay. Without it, each secret is an environment variable of
the pod, which `kubectl describe`, a crash dump and each child process can read; with it, each secret is a file of
the mode 0400 that only the process reads.

With the Component, a missing Secret or a missing key stops the pod before the container starts. The kubelet cannot
mount the volume, so the pod stays in `ContainerCreating` (not `CreateContainerConfigError`), and the kubelet writes
a `FailedMount` event that names the volume, the Secret and the key, for example:

```text
Warning  FailedMount  kubelet  MountVolume.SetUp failed for volume "orders-database" : secret "orders-database" not found
Warning  FailedMount  kubelet  MountVolume.SetUp failed for volume "orders-database" : references non-existent secret key: url
```

The process never runs, so it writes no log. To find the cause, read the events of the pod:

```sh
kubectl describe pod -n <namespace> <pod>
kubectl get events -n <namespace> --field-selector reason=FailedMount,involvedObject.name=<pod>
```

The kubelet tries again, and the pod starts when the Secret holds the key.

### Trust a SpiceDB that a private CA signs

From runtime v0.203.0 (rest-crud 3.271.0, rpc-service and browser-service 1.271.0), a service connects to a SpiceDB
whose certificate a private certificate authority signs, such as a CA issuer of cert-manager. Without
`STEGO_SPICEDB_CA_FILE`, the service verifies SpiceDB with the system roots only, and the start stops with the stage
`service.start.spicedb`, the fault `spicedb.certificate` and the cause `certificate_refused`. From runtime v0.214.0 its remedy, and the remedy of the
migration Job, also names `STEGO_SPICEDB_CA_FILE`. `STEGO_SPICEDB_CA_FILE` names a PEM file of certificate
authorities. The process adds them to the system roots, and still verifies the name of the server. The api, worker
and controller modes and the migration Job read the file. The generated Deployments and the migration Job take the
variable from the ConfigMap. STEGO does not mount the file: the overlay mounts it.

1. Give SpiceDB a certificate from the CA issuer. For example, with cert-manager and the SpiceDB operator:

   ```yaml
   apiVersion: cert-manager.io/v1
   kind: Certificate
   metadata:
     name: spicedb-grpc
     namespace: orders
   spec:
     secretName: spicedb-grpc-tls
     dnsNames:
       - spicedb.orders.svc
       - spicedb.orders.svc.cluster.local
     issuerRef:
       kind: Issuer
       name: orders-ca
   ---
   apiVersion: authzed.com/v1alpha1
   kind: SpiceDBCluster
   metadata:
     name: spicedb
     namespace: orders
   spec:
     secretName: spicedb-config
     config:
       datastoreEngine: postgres
       tlsSecretName: spicedb-grpc-tls
   ```

   cert-manager writes the key `ca.crt`, the certificate of the CA, into the Secret `spicedb-grpc-tls`. Use the
   name of the certificate in `STEGO_SPICEDB_ENDPOINT`, such as `spicedb.orders.svc:50051`, not an IP address.

2. Set the path in the ConfigMap, through the `configuration` of the environment file:

   ```yaml
   configuration:
     STEGO_SPICEDB_ENDPOINT: spicedb.orders.svc:50051
     STEGO_SPICEDB_CA_FILE: /etc/orders/spicedb-ca/ca.crt
   ```

3. Mount only the key `ca.crt` with the mode 0440 (or 0400) on each Deployment and on the migration Job. The process
   refuses a file that other users can read or that its group can write (the check is `mode & 0o137`). The
   Kubernetes default mode of a Secret or ConfigMap volume is 0644, and the process refuses it. The mode 0440 needs
   the pod `fsGroup`, so that the process, which does not run as root, reads the file through its group: on
   OpenShift the restricted-v2 SCC sets it; on another cluster, list the Component `fs-group` (see
   [Secrets as files](#secrets-as-files)). A patch of the overlay for the api Deployment:

   ```yaml
   patches:
     - target:
         kind: Deployment
         name: orders
       patch: |-
         - op: add
           path: /spec/template/spec/volumes/-
           value:
             name: spicedb-ca
             secret:
               secretName: spicedb-grpc-tls
               defaultMode: 0440
               items:
                 - key: ca.crt
                   path: ca.crt
         - op: add
           path: /spec/template/spec/containers/0/volumeMounts/-
           value:
             name: spicedb-ca
             mountPath: /etc/orders/spicedb-ca
             readOnly: true
   ```

   Write the same patch for the worker Deployment (`orders-worker`) when the service has one, and for the
   migration Job. The name of the Job changes with each release, so select it by its label:

   ```yaml
     - target:
         kind: Job
         labelSelector: app.kubernetes.io/component=migration
       patch: |-
         # the same two operations as for the Deployment
   ```

   The Secret must be in the namespace of the service. When SpiceDB is in another namespace, copy only `ca.crt`
   there, for example with trust-manager, and give the bundle volume the mode 0440 too.

The process reads the file once, at the start. When the CA changes, restart the pods after the volume holds the
new certificate, for example with `kubectl rollout restart deployment/orders deployment/orders-worker`, and run the
next migration Job after the change. Until the restart, a pod verifies with the old CA. During a change of CA, put
the old and the new certificate in the file, restart, and remove the old one later.

## The CI file

When the declaration has `delivery.ci`, `stego apply` writes the CI file from the pins of the registry's
`ci-pipeline` component. The shipped component states no provider yet, so `stego apply` writes no CI file and says
so in the plan.

- `github-actions` (`.github/workflows/stego.yml`): the `check` job runs on a pull request, with read permission to
  the contents only, and never pushes or signs. The `release` job runs only on a push to the repository's default
  branch or on a tag, and it pushes and signs the image.
- `konflux` (`.tekton/<service>-push.yaml`): one PipelineRun on a push to the branch `main`. The branch is fixed
  for now. A repository whose default branch is not `main` gets no Konflux run on push. The PipelineRun gives the
  build of the standard pipeline the offline `Containerfile` (`dockerfile`), the hermetic mode (`hermetic: "true"`)
  and the Go module prefetch of the project folder (`prefetch-input`), so the build reads only the prefetched
  modules with the network off.
