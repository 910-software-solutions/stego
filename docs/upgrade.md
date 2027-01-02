# Upgrade a STEGO service

This guide tells an operator how to move a running service to a newer STEGO
release. It gives the general procedure, the release notes of each change
that needs an action from you, and the steps of each action. For the
operations after the upgrade, such as a rotation of a secret or a restore,
see [Day-2 operations](operations.md).

A release of STEGO is a tag vX.Y.Z of this repository, which `.github/workflows/release.yml` cuts from main with
release notes; the runtime library has its own tags, `registry/runtime/vX.Y.Z`. Earlier releases were commits of
this repository, with no version. The archetypes
`rest-crud`, `rpc-service` and `browser-service` have their own versions. The
release notes below name the first archetype versions that hold each change.
The version of an archetype is in `registry/archetypes/<archetype>/archetype.yaml`,
and `.stego/state.yaml` of your project records the versions that your last
`stego apply` used. Some notes name a version of the STEGO runtime library
instead. Your service uses the version that the line
`github.com/910-software-solutions/stego/registry/runtime` of its `go.mod` names.

## The procedure

Do these steps for each upgrade. Do them in this order.

1. Find the archetype version that your service runs now. Read each release
   note below whose version is after it and at or before the target version.
   Do the action of each note in the order of the table.
2. Take a backup of the database of the service. See [Restore from a
   backup](operations.md#restore-from-a-backup) for what the backup must hold.
3. Make the new release of the service. Use the new `stego` binary on the
   declaration of the release that runs now, and give `--base` the commit or
   tag of that release. Run the commands in this order:

   ```sh
   stego test
   stego fill sign <fill>
   stego validate
   stego compat --base <tag of the running release>
   stego plan --base <tag of the running release>
   stego apply --base <tag of the running release>
   stego deps
   ```

   From STEGO 3.269.0, `stego compat` exits 2 with a cause class when it cannot run the checks of `stego validate` for a cause other than the registry; run `stego validate` to see the cause.

   Before `stego apply`, `stego compat` can warn that `migrate.go`, or its
   digest in `.stego/state.yaml`, `is not what a new generation of the head
   gives`. In an upgrade, this warning is expected: the new `stego` generates
   other files than the release before, and `stego apply` writes them. compat
   checks the declaration and the committed files against the base all the
   same. Run `stego compat --base <tag of the running release>` again after
   `stego apply` and the commit, and the warning goes.

   The SIGNERS check of `stego validate` and `stego plan` reads the `SIGNERS`
   of `--base`. With the tag of the running release, each fill that a key
   signed which a reviewed change added to `SIGNERS` after that release gets a
   warning, and `--strict` refuses it. Thus in a release pipeline, run the
   SIGNERS check against the commit of the default branch that you release,
   whose `SIGNERS` each pull request checked and merged:
   `stego validate --strict --base origin/main`. Give `stego plan --base`
   and `stego apply --base` the tag of the running release, for the schema
   check, and no `--strict`: their SIGNERS warnings then name the keys that
   were added after that release, which the pull requests checked. See
   [Who signs the fills](../README.md#who-signs-the-fills).

   Run `stego test` first. A new STEGO release can change the contract of a
   fill, such as the command contract, also when you do not change the fill.
   Then the evidence of the fill is stale, and `stego validate`, `stego plan`
   and `stego apply` refuse it: `fill "<fill>" is stale ... the contract
   command.command changed after its evidence; run stego test, then stego
   fill sign <fill>`. `stego test` runs the tests of each fill on the new
   contracts and records new evidence. Review each fill, its diff and the
   change of its contract, then run `stego fill sign <fill>` for each fill
   whose evidence `stego test` recorded. When a test does not
   compile, such as with `too many arguments in call to`, do the action of
   its release note (step 1) and run `stego test` again. When `stego plan`
   says that the declaration needs add steps and saved no plan, run `stego
   apply --base` without `--saved-plan`. See [Schema changes](schema-changes.md). When a
   Go build fails with `could not import log/slog`, see [A Go build fails
   with "could not import log/slog"](#a-go-build-fails-with-could-not-import-logslog).
4. Make each new Secret, grant and role that the release notes name, before
   you deploy. A pod that needs a Secret key that is not there does not start.
   `stego env check` finds a missing Secret of the environment file:

   ```sh
   stego env check --requirements deploy/platform-requirements.yaml env/<environment>.yaml
   ```

5. Deploy the release. The migration Job runs first, then the Deployments.
   See [The migration Job](delivery.md#the-migration-job).
6. Look at the result:
   - `kubectl rollout status` of `<service>` and of `<service>-worker`.
   - The log of each pod: a line `the database does not satisfy the schema
     manifest` is an alert. A pod of the new release must not write it.
   - The parked list of each destination of a consuming worker (see [Add a
     subscription to a running service](#add-a-subscription-to-a-running-service)).
   - The parked list of the destination `authz`, when the release adds a
     relation to `authz/schema.zed` (see [Resolve the parked messages of the
     destination authz](#resolve-the-parked-messages-of-the-destination-authz)).
7. If you must go back, go back by one release only. See [Which older releases
   can run on a newer database](operations.md#which-older-releases-can-run-on-a-newer-database).

Do not skip a release that holds a contract step of a schema change. `stego
compat` compares your change with the base that you give it. It cannot see a
release that you did not deploy.

## The clients of the release before

During the rollout, the release before and the new release serve the same
routes. After the rollout, the clients that you built for the release before
still call the service until you build them again. This section tells what
such a client gets from the new release. In walkthrough 18, the HTTP and the
gRPC clients of a release with runtime v0.138.0 worked against a release with
runtime v0.165.0, except for the cases below.

- **An idempotency key that the release before stored.** A request again
  with the same key, method, path and body gets the stored answer while the
  service keeps the key, 24 hours by default. A request with the same key and
  another path or body gets 422 with the problem type
  `idempotency-key-reused`. A request with the same key and the same body
  also gets 422 when the new release makes the fingerprint of the request in
  another way: when the release before had no key ring and the new release
  has one, such as from 3.189.0 for a service with a `pii` field or from
  3.211.0 for a service with a `debug_redact` member, or when the key ring no
  longer holds the key that made the fingerprint. The answer carries
  `Idempotency-Kept: 1` from 3.216.0. After a 422, do not send the key again.
  Read the state of the resource, and send a new write with a new key only
  when the first write was not done.
- **A field that a retype changes.** The new release reads and writes the
  field in its new JSON type, such as `"7"` in place of `7`. It refuses a
  write of the old type with 400 and the problem type `validation-error`,
  which names the field. A client must read both types while the two
  releases run, and write the new type only to the new release. A require
  also refuses a create that does not send the new field. See [Retype and
  require](schema-changes.md#retype-and-require).
- **A member that the entity does not take.** From 3.227.0, a create, an
  update and an upsert refuse such a member, such as a field that a drop
  removed, a typo or a name in another letter case, with 400 and the problem
  type `validation-error`. The problem names the member, and the write
  changes nothing. From 3.215.0, a patch refuses such a member in the same
  way. Before 3.227.0, a create and an update ignored the member and answered
  as for a body without it: a create gave 201, and the value was lost. See [A
  client that still sends the dropped field](schema-changes.md#a-client-that-still-sends-the-dropped-field).
  A command refuses such a member in its body too, with 400 and the problem
  type `bad-request`, and runs nothing. From 3.245.0, the member `field` of
  the problem names the member, such as `carrier` or `address.zip`, as for a
  collection write. Before 3.245.0, the problem of a command did not name the
  member: look for the member in the body that the client sent.
- **An idempotency key that is not a structured string.** A request whose
  `Idempotency-Key` header is there, but is not one structured string of 1 to
  255 characters, gets 400 with the problem type `idempotency-key-invalid`,
  and the write changes nothing. A gRPC command gives the message
  `idempotency-key-invalid`. The release that gives it depends on the
  request:
  - A command, and a collection write of a service with an `idempotency`
    setting: from 3.235.0. Before, such a key got `idempotency-key-missing`,
    which is now only for a request with no header.
  - A collection create or patch of a service with no `idempotency` setting:
    from 3.242.0, and a key used with another body gets 422 with
    `idempotency-key-reused`. Before 3.242.0, the problem type of both was
    `about:blank`.
  - A collection create or patch whose body is not valid too: from 3.243.0
    the key is checked first. Before, the body check answered first, with
    `validation-error`.

  For a collection write, the member `code` of the problem does not change:
  it stays `<SVC>-VAL-001` for the 400 and `<SVC>-INT-001` for the 422. The
  400 and the 422 of the key of a command have no member `code`, in the
  release before and in the new release: a client of a command reads `type`.
  Send the key in double quotes, such as `"k-1"`. A client of the release
  before that reads only `idempotency-key-missing` or `about:blank` must also
  read the new types; a client of a collection that reads only `code` sees no
  change.
- **A repeated apply of the CLI.** From 3.235.0, an apply of the same
  document, whose values the service already stores, reports `unchanged` and
  sends no patch. A CLI of the release before reports `configured` and sends
  the patch. A script that reads the status of an apply must accept both.
  A CLI before cli-application 1.25.0 (rest-crud 3.238.0) can also make a
  second resource of the same name: its lookup does not wait for the
  permission of the resource that the first apply made, so an apply of the
  same document soon after the first does not find the resource and creates
  it again. In walkthrough 20, a CLI of cli-application 1.24.0 applied one
  document two times and made two rows. Build the CLI again from the new
  release. Until then, run an apply of a new document only once, and use
  `get` to see the resource before you apply the document again. A service
  that holds the name unique refuses the second create with 409.
  A CLI before cli-application 1.30.0 (rest-crud 3.258.0) still fails a
  second apply of a document that holds a secret field, such as with
  `apply cannot change the field serial_ref`: it compares the secret field,
  whose stored value can differ from the document, and puts it in the
  write. The new release of the service does not change this, as the fault
  is in the CLI.
  In walkthrough 25, a CLI of the release before failed in this way against
  the new release. Build the CLI again from the new release: from 1.30.0,
  `apply` leaves each secret field of a resource that exists out of the
  patch, and `--set-secret FIELD` sends a new value.
- **An entity that a drop removes.** From the expand step of the drop, the
  new release serves no route of the entity and its collections, so a
  request to such a route gets 404. The release before still serves them
  until it stops. See [Remove an entity](schema-changes.md#remove-an-entity).
- **A generated client of the release before.** The CLI and the SDKs hold the
  OpenAPI document of the release that you built them from. Thus they do not
  know a later change of the document:
  - A CLI before cli-application 1.17.0 does not read `Idempotency-Kept`. It
    sends a write again after a 5xx answer by the flag of its own document.
  - A CLI that you built before a member had the mark `debug_redact` gives
    that member a flag, which puts the secret in the shell history and the
    process list. A CLI that you built before a command was Sensitive writes
    its answer to standard output.
  - A client that you built before a retype sends and reads the old JSON
    type of the field.
  - A TypeScript SDK before typescript-sdk 1.4.0 (rest-crud 3.245.0) never
    sets `SDKError.apiCode` for the refusal of a command, which answers
    `application/problem+json`, and refuses an error code with a dot in
    `error_codes`, such as `shipment.not_draft`. Such a client reads only
    `status` and `code` of the error. Build it again, and list the codes that
    the UI needs under `overrides.typescript-sdk.error_codes`.
  - A TypeScript SDK before typescript-sdk 1.5.0 (rest-crud 3.250.0) gives
    only `status`, `body` and `etag` in its result. It does not give
    `authzRevocationLocation`, so a page cannot send `authzRevocationAfter`
    on a write right after a create, and such a write can get 404 for about
    one second. Build it again (see [the README of the
    component](../registry/components/typescript-sdk/README.md)).
  - A TypeScript SDK that you built before the expand step of a seal fails
    each read and each list of the entity with `invalid_response`, because
    its schema requires the sealed field, and the new release does not give
    it. A TypeScript SDK that you built from the new release fails in the
    same way against the release before, which still gives the field. The Go
    SDK and the CLI keep reading in both cases. So build the TypeScript SDK
    and the browser service that holds it again from the release of the
    expand step, and deploy the browser service only after the rollout of the
    expand step, when the release before serves no more requests. Between the
    two, the browser pages that read the entity show an error: plan the two
    deploys close together, such as in one maintenance window.
  - A browser service holds the copy of the TypeScript SDK of each API in
    its UI assets, such as `ui/assets` or the bundle `ui/assets.zip`, as it
    was at the last release of the browser service. Nothing copies it again
    when an API has a new release, and `stego validate` of the browser
    service does not find a copy that is older than its API. Thus, at each
    release of an API, copy its `out/tssdk/index.js` (and its declarations)
    into the UI assets again, build the UI and the browser service, and
    deploy them. In walkthrough 28, the old copies failed with
    `invalid_response` after a retype from `int32` to `int64` and after a
    seal (TS-PORTAL).

  Build the CLI and the SDKs again from the OpenAPI document of each new
  release, and give the new clients to their users before you stop the
  release before. A CLI of the new release that calls the release before
  writes a warning to standard error when an answer has no
  `Idempotency-Kept` header. The warning changes no answer and no exit code.
- **A gRPC client.** A gRPC answer has no `Idempotency-Kept` metadata. After
  a failure, send the command again only with the same key: the service then
  gives the stored answer, or runs the command once.

## Release notes

Each row is a change that needs an action from you. The versions are the
first versions of the archetypes that hold the change. A dash means that the
archetype does not have the change.

| rest-crud | rpc-service | browser-service | Change | Action |
|---|---|---|---|---|
| 3.147.0 | 1.147.0 | 1.149.0 | browser-backend 4.6.0. The binary of a browser service has the mode `migrate`. The migration Job makes the session table and checks the database roles. The check needs a NOLOGIN owner role and a migration login in it. | [Move a browser-service database to the owner and migrator logins](#move-a-browser-service-database-to-the-owner-and-migrator-logins) |
| 3.160.0 | 1.161.0 | 1.163.0 | `stego init` writes `go.mod`, and each later command reads the module path from it. `STEGO_MODULE` has no effect. | [Remove STEGO_MODULE](#remove-stego_module) |
| 3.169.0 | 1.169.0 | - | The base has two Deployments: `<service>` runs the api mode, and `<service>-worker` runs the worker and controller modes. Both hold `DATABASE_URL`. | Remove an overlay patch of `STEGO_MODE` (see [Probes and modes](delivery.md#probes-and-modes)). Roll both Deployments after each change of a database password ([Rotate a database password](operations.md#rotate-a-database-password)). |
| 3.173.0 | 1.175.0 | - | kafka-producer 3.3.0 and kafka-consumer 0.3.0 read the Kafka password and the CA file from the Secret `<service>-kafka-client`. | [Make the Secret of the Kafka client](#make-the-secret-of-the-kafka-client) |
| 3.176.0 | 1.178.0 | - | The worker Deployment runs as the ServiceAccount `<service>-worker`, not `<service>`. | [Give the worker ServiceAccount its grants](#give-the-worker-serviceaccount-its-grants) |
| 3.179.0 | 1.181.0 | 1.182.0 | `stego fill create` writes a test that does not name `ErrNotImplemented`. `stego test` names the cause when an old scaffold test still expects it. | [Write the tests of your fills](#write-the-tests-of-your-fills) |
| runtime v0.134.0 | runtime v0.134.0 | - | A new consumer waits for its worker tuple, so a new subscription no longer parks its backlog. The refresh age of the OIDC key set is the `max-age` of the issuer. A second cursor key can open cursors. A route that does not exist answers 404. A retire removes the tuples of the rows of the tenant. A message that an older runtime counted toward poison keeps its count. | [Add a subscription to a running service](#add-a-subscription-to-a-running-service), [Rotate the OIDC signing key](operations.md#rotate-the-oidc-signing-key), [Rotate the cursor key](operations.md#rotate-the-cursor-key). Before the upgrade, resolve each parked message of a consuming worker (see [See and resolve the parked messages](commands-queries-workers.md#see-and-resolve-the-parked-messages)): a message that the older runtime almost parked can park soon after the upgrade. |
| 3.182.0 | 1.184.0 | - | Checking refuses a `route` on a query whose `method` is a gRPC server stream: no handler served it. The query contract names the repository of an entity with the plural of its table, such as `GetEntryEntries`; the old name, such as `GetEntryEntrys`, stays one release as a deprecated function. Runtime v0.136.0: a write waits for the revocation that `Authz-Revocation-After` names, and a unique violation names the fields of its key. | [Remove the route of a stream query](#remove-the-route-of-a-stream-query), [Use the new names of the query repositories](#use-the-new-names-of-the-query-repositories). A client that creates a child at once after its parent can send `Authz-Revocation-After` (see [Write a child at once after its parent](commands-queries-workers.md#write-a-child-at-once-after-its-parent)). |
| runtime v0.137.0 | runtime v0.137.0 | - | A field with `sensitivity: secret` is sealed at rest: the column of a readable secret holds sealed bytes (`bytea`), and a `compare_only` field holds an Argon2id hash. The api, worker and controller modes do not start without the key ring of the Secret `<service>-secret-key-ring`. In a fill, the type of a secret field is `sealed.Secret` (read its text with `Reveal()`) or `sealed.Compared` (check a value with `Matches`). A field that a release before v0.135.0 declared secret was stored in clear: `stego compat` and `stego plan` refuse the release until you declare a seal step for it. | [Seal the secret fields of a release before runtime v0.135.0](#seal-the-secret-fields-of-a-release-before-runtime-v01350) |
| 3.189.0 | 1.190.0 | 1.191.0 | Runtime v0.138.0 and postgres-adapter 6.14.0: the seal step is built. A service with a `pii` field and no `secret` field also needs the key ring, which seals the stored answers of its idempotency keys. A retry of a key that the release before stored gets `idempotency-key-reused`. | [Make the key ring of a service with a pii field](#make-the-key-ring-of-a-service-with-a-pii-field) |
| 3.199.0 | 1.199.0 | 1.199.0 | Runtime v0.150.0, postgres-adapter 6.17.0, command 1.13.0 and rest-api 4.19.0. A process of the release of the expand step of a seal goes on after the contract step drops the clear column. `stego compat` and `stego plan` refuse the contract step of a seal over a base with a runtime before v0.150.0. The update request of an entity with a secret field requires no secret: an update that leaves it out keeps it. Checking refuses a field named `kind` or `href` of an entity that a collection serves. | Before the contract step of an open seal, deploy a release with runtime v0.150.0 or later and the seal still at expand (see [The contract step of a seal](schema-changes.md#the-contract-step-of-a-seal)). Give a field named `kind` or `href` another name: when the base stores it, add a field of another name and drop the old one, because a rename keeps the API name. |
| 3.206.0 | 1.206.0 | 1.206.0 | command 1.14.0: the repository of an entity with its own resource type is the type `<Entity>Repo`. Its `GetForUpdate`, `GetForDelete`, `Update` and `Delete` take no parent, and an update that changes a reference is `Move`. A fill that gives a parent to one of them does not compile: `too many arguments in call to`. Runtime v0.154.0: a process whose database lacks a table or a column of its manifest, such as after a roll back past a contract step, starts not ready; the api Deployment of a service with modes has the readiness `/readyz/modes`. After an offset reset, a record that comes again takes its place before the later messages of its row, and a message parked as poison goes back to pending when an earlier message of its row is done. | [Give no parent where the repository takes none](#give-no-parent-where-the-repository-takes-none). Remove an overlay patch of the readiness probe of `<service>`. See [Which older releases can run on a newer database](operations.md#which-older-releases-can-run-on-a-newer-database) and [Repair a wrong order with an offset reset](subscriptions.md#repair-a-wrong-order-with-an-offset-reset). |
| 3.209.0 | 1.209.0 | 1.209.0 | Runtime v0.157.0, postgres-adapter 6.19.0, command 1.15.0 and rest-api 4.21.0. A field written `sensitivity: public` is a field with no sensitivity: a list searches and orders it, and its table has its search index. A seal `from: public` keeps the search index of the field, as a seal with no `from`. `stego compat` and `stego plan` refuse the contract step of one seal of an entity while the base holds another seal of the same entity open. A process of the release of the expand step writes the clear column again when a restore brings it back, and the seal job completes no pass with no checkpoint while the clear column is there. | Declare the contract steps of the open seals of one entity in the same release (see [The contract step of a seal](schema-changes.md#the-contract-step-of-a-seal)). |
| 3.211.0 | 1.211.0 | 1.211.0 | rest-api 4.22.0, cli-application 1.13.0, command 1.16.0 and runtime v0.158.0: a member of a command message that the proto file marks `[debug_redact = true]` is a secret. The OpenAPI document gives it `x-sensitive: true`. The generated CLI gives it no flag: give it in `--body FILE`. A command whose answer holds such a member writes its answer only to `--output-file FILE`. A service with such a member reads the key ring, which keys the fingerprints of its idempotency keys and seals their stored answers. `stego validate` gives the warning `unmarked-secret-member` for a member of a command request that has the name of a secret field of an entity that the command writes and has no mark. The warning does not stop validate, plan or apply. | Mark each secret member of a command request and response, such as a PIN, with `[debug_redact = true]` (see [A secret member](commands-queries-workers.md#a-secret-member)). A service with no `secret` and no `pii` field then needs the key ring: make it as for a `pii` field (see [Make the key ring of a service with a pii field](#make-the-key-ring-of-a-service-with-a-pii-field)). Build the CLI again, and give each secret member in a body file. |
| 3.214.0 | 1.214.0 | 1.214.0 | rest-api 4.23.0, command 1.17.0, cli-application 1.15.0 and runtime v0.160.0. The runtime refuses to serve a command with a secret member when the service has no key ring. Generation refuses a route whose path parameter is a secret member. A command whose answer holds a secret member at any depth is Sensitive. A Sensitive command refuses `--output-file -`. The CLI refuses a `--body FILE` that holds a secret member when the group or other users have access to the file. | Make the key ring before you deploy a release with a secret member. Give a secret member in the body, not in the path. Use `chmod 600` on each body file that holds a secret. |
| 3.215.0 | 1.215.0 | 1.215.0 | rest-api 4.24.0: a patch refuses each body member that is not a patchable field, `kind`, or a field that a collection write cannot change. The names must match in letter case: a member such as `Title` for the field `title` is refused. The answer is a 400 validation problem that names the member, and the patch changes nothing. Before, a patch ignored such a member and answered 200. The OpenAPI document gives each `<Collection>PatchRequest` with `additionalProperties: false`. cli-application 1.16.0: an apply of the same documents again leaves out each create-only field whose value is the stored one. | Send in a patch only the fields that `patchable` names, in the letter case of the OpenAPI document, and after a rename the API name of the field. Build the clients again from the new OpenAPI document (see the operations of a collection in [Quick start](../README.md#quick-start)). |
| 3.216.0 | 1.216.0 | 1.216.0 | idempotency 0.2.0, command 1.18.0, rest-api 4.25.0 and 4.26.0, cli-application 1.17.0 and 1.18.0, go-sdk 2.2.1, typescript-sdk 1.2.3, http-application 2.3.1 and runtime v0.161.0. Each answer to a create, a patch or a command whose request carries an `Idempotency-Key` that the service keeps carries the header `Idempotency-Kept: 1`, also a problem and a 5xx answer. The header is for HTTP only: a gRPC answer has no such metadata. The generated CLI sends a write again after a 5xx answer only when the answer carries the header. A 2xx answer with no header to a write whose key the CLI expects kept gives a warning on standard error, because the CLI and the service can be of different releases. The OpenAPI document marks the root of a command answer `x-stego-opaque` when the message holds a `google.protobuf.Any`, `Struct`, `Value` or `ListValue` member at any depth. The CLI makes such a command Sensitive: its answer goes only to `--output-file FILE`. A query answer gets no such mark. The CLI refuses a token file, a configuration file and a secret body file that another user owns. | Build the CLI and the SDKs again from the new OpenAPI document. Make sure that no proxy in front of the service adds `Idempotency-Kept`: the CLI trusts the header to send a write again. Give a command with an opaque answer `--output-file FILE`. Never put a secret in a query answer: a call that makes a secret, such as an API key, is a command with a `debug_redact` member. Make the CLI user the owner of its token, configuration and body files. |
| 3.220.0 | 1.220.0 | 1.220.0 | grpc-application 2.4.0, cli-application 1.20.0 and runtime v0.163.0. Only the api Deployment gets `STEGO_GRPC_TLS_CERT` and `STEGO_GRPC_TLS_KEY` and mounts the Secret `<service>-grpc-tls`, which holds the private key of the gRPC server. The worker Deployment and the migration Job no longer get them. The two variables are not required on their own in the platform requirements: they are required when the process serves gRPC, so `stego env check` does not name a missing path of them. `APPLY_CONFIG`, the configuration file of the generated CLI, is in no pod, and the platform requirements do not list it. `command.NewToken(size)` gives a fill 16 to 64 random bytes from `crypto/rand` for a secret that the command issues. The contract of each command fill and worker fill now imports the `command` package, so a fill can call it also in a service with no secret field. `crypto/rand` stays out of the imports of a fill. | Remove each overlay patch that gives the gRPC TLS Secret, or `STEGO_GRPC_TLS_*`, to the worker Deployment or the migration Job. Keep the Secret `<service>-grpc-tls`, and give the api pods the paths of its files, or list the Component `secret-files` in the overlay. Remove `APPLY_CONFIG` from the environment file and the overlays, and set it only in the shell of the CLI user. Make each secret that a fill issues with `command.NewToken`, never from an ID, the time or a hash of the input (see [The imports of a fill](fills.md#the-imports-of-a-fill)). When `stego validate` names a fill as stale, run `stego test` and `stego fill sign <fill>` (step 3 of [The procedure](#the-procedure)). |
| 3.226.0 | 1.226.0 | 1.226.0 | Runtime v0.165.0. When the database refuses a prepared statement with SQLSTATE 0A000 `cached plan must not change result type`, such as after a person drops a column and adds it again while the service runs, the runtime makes each connection of the pool prepare its statements again. It runs a command once more in a new transaction, with no wait. A query answers 500 one time, and the next call passes. Thus a fill can run two times in one request. | Make each fill do no effect outside its transaction, such as a call to another system, or make that effect idempotent: send each change to another system as an effect through the outbox (see [Effects](commands-queries-workers.md#effects)). |
| STEGO commit 40f7f991f | STEGO commit 40f7f991f | STEGO commit 40f7f991f | The archetype versions stay 3.226.0 and 1.226.0; grpc-processes 1.8.0. `stego compat` and `stego plan` refuse a drop of a field whose seal is open in the base, and a drop of an entity that has such a field. The fault names the seal and gives its contract step as the change to declare. A drop of a field that the base stores secret, whose `definition` gives the field in clear, gets a fault that tells you to add the item `secret` to the definition. Another field of the entity can drop while the seal stays open. `stego env check` prints a notice for a path variable of the api mode that names the file of a secret, such as `STEGO_GRPC_TLS_CERT`, when the environment file gives it no value. The notice is not a failure. | Contract the seal first, with the step `{change: <seal>, phase: contract}` in a release of its own, then declare the drop in a later release (see [The contract step of a seal](schema-changes.md#the-contract-step-of-a-seal)). In the definition of the drop of a sealed field, add the item `secret` before a pattern. For each notice of `stego env check`, give the path of the file in the environment file, or list the Component `secret-files` in the overlay. |
| 3.227.0 | 1.227.0 | 1.227.0 | rest-api 4.27.0: a create, an update and an upsert refuse each body member that is not a field of the entity by its API name, `kind`, `id` or `href`. The names must match in letter case: a member such as `Title` for the field `title`, a typo, the declared name of a renamed field or `tenant_id` is refused. The answer is a 400 validation problem that names the member, and the write changes nothing. Before, the write ignored such a member and answered 2xx, and the field was not set. A body may still give `id`, `href` and each field that the server sets, as a read gives them: the server ignores these values. A body that gives an implicit field of the collection another value than the value of the collection is refused too; before, the value of the collection replaced it. The OpenAPI document gives each `<Entity>CreateRequest` and `<Entity>UpdateRequest` with `additionalProperties: false`, marks each member that the server sets `x-output-only`, and each member that the body may only repeat `x-kept`. cli-application 1.21.0, go-sdk 2.2.2 and typescript-sdk 1.2.4 take the new document. | Send in a create, an update or an upsert only the fields of the entity, in the letter case of the OpenAPI document, and after a rename the API name of the field. Leave an implicit field out, or give the value of the collection. Build the CLI and the SDKs again from the new OpenAPI document (see the operations of a collection in [Quick start](../README.md#quick-start)). |
| 3.232.0 | 1.232.0 | 1.232.0 | Runtime v0.168.0 and postgres-adapter 6.20.0. The seal checkpoint keeps the database and the start of the database server where the seal job last saw it. After a restore, or a restart of the database server, the first run of the seal job records that it saw the row and waits; a pass that has not started runs 3 minutes later, at the next run. Before, a restore kept the time of the row from the dump, and the 3-minute wait did not apply. A runtime before v0.168.0 does not keep the first sight of the row, so its controller never starts a pass on such a row. | After a restore of a database with an open seal, expect the first pass at the second run of the seal job, 10 minutes after the start of the worker (see [Restore from a backup](operations.md#restore-from-a-backup)). To roll back to a release with a runtime before v0.168.0 while a seal is open, run the migration Job of that release again before you start its worker; else its controller never starts a pass. |
| 3.235.0 | 1.235.0 | 1.235.0 | Runtime v0.171.0, idempotency 0.3.0, command 1.23.0, rest-api 4.31.0 and cli-application 1.24.0. A request whose `Idempotency-Key` header is there but is not one structured string of 1 to 255 characters gets 400 with the new problem type `idempotency-key-invalid`; `idempotency-key-missing` is now only for a request with no header. A gRPC command gives the message `idempotency-key-invalid` for such a key. The create-request schema of the OpenAPI document does not require a field with a declared default, such as `stock` with `default: 0`: a create that leaves it out stores the default. The generated Go SDK thus gives such a member of a create request as a pointer, and the generated CLI no longer requires its flag. The CLI names the missing field when `apply` refuses a document, gives the problem type and the failed fields of a 400 problem, and reports `unchanged` and sends no patch when an apply of the same document finds the stored values. | A client that reads the problem type of a 400 also reads `idempotency-key-invalid`. Build the Go SDK, the TypeScript SDK and the CLI again from the new OpenAPI document; in Go, give a defaulted member of a create request as a pointer, or leave it out to store the default. A script that reads the status `configured` of a repeated apply also reads `unchanged`. |
| 3.236.0 | 1.236.0 | 1.236.0 | Runtime v0.172.0 and postgres-adapter 6.21.0. The database instance of a seal checkpoint is now the database, the start of its server, and the table `stego_schema.seals`. So a restore in place, with `pg_restore --clean` and no `--create`, is a new instance too. In a new instance, as after a restore or a restart of the database server, the first run of the seal job ends the pass of the row, also a completed pass, and waits. The next run does a new pass. The contract step of a seal refuses with `the last pass of the seal job did not run in this database instance` until that pass completes. Before, a completed pass in a dump counted after the restore. A database server that restarts more often than each 10 minutes never gets a pass. The functions of the seal checkpoints are no longer in the body of a migration: each migration Job runs them again with `CREATE OR REPLACE`, so a database where the expand step of a seal ran with postgres-adapter 6.19.0 or 6.20.0 passes the ledger check and gets the new functions. Its ledger rows keep their digests, which this release accepts as earlier digests of the same steps. The first run of the seal job after the upgrade sees each open seal in a new database instance, so each open seal does one more pass. | After the upgrade, after a restore of a database with an open seal, and after a restart of the database server, run the release of the expand step with its controller until the seal job logs `seal of a secret column` with `completed=true` again, and only then run the migration Job of the contract step (see [Restore from a backup](operations.md#restore-from-a-backup)). Keep the database server up for two runs of the seal job, at most 20 minutes, and the time of the pass. You need not contract an open seal before the upgrade. Do not put the contract step of a seal in the first release that you build with postgres-adapter 6.21.0 or later: first build the release of the expand step again with this STEGO, deploy it, and let its seal job complete a pass. Then deploy the release of the contract step. Until then the contract refuses, and its refusal names this remedy. Build that release with 3.242.0 or later: when postgres-adapter 6.14.0 to 6.20.0 wrote the expand step, `stego plan --base` of 3.236.0 to 3.241.0 refuses the build with ST-GEN-INV38 (see the row 3.242.0). On the services of walkthrough 20, `stego plan --base`, `stego apply --base`, `stego compat`, `stego deps` and the build of 3.243.0 accept the expand steps that runtime v0.171.0 (postgres-adapter 6.20.0) wrote, of an open seal and of a contracted seal. |
| 3.238.0 | 1.238.0 | 1.238.0 | cli-application 1.25.0. No kind loses `apply`. After a create that the service answers 409, because an entity holds `name` unique (`unique: true`, or a `unique_composite` of `name` and implicit fields), apply looks the resource up again and reports `unchanged`, or `failed` for other values or a resource that it cannot see. The CLI keeps the `Authz-Revocation-Location` of its last write in its configuration file and sends it in `Authz-Revocation-After` on each apply lookup, so an apply soon after a create finds the resource and makes no second one. It stops sending a kept value that is older than 10 minutes or whose lookup answer is no longer pending, and keeps nothing from a write after a login to another service. When the name is not unique, two clients that apply one new name at the same time can still make two resources; `apply --help` says so. When the patch takes `If-Match`, apply sends the generation that it read. A failed request gives the problem type and each entry in double quotes. Checking refuses a `default` on a field that a collection names in its `scope`. | To close the race of two clients on a new service, declare `unique: true` on the field `name` of the entity; on an entity of the base, declare a unique step of the field from 3.249.0 (see [Unique steps](schema-changes.md#unique-steps)). A script that reads the problem text of the CLI reads the quoted form. Remove the `default` of a scope field. |
| 3.240.0 | 1.240.0 | 1.240.0 | Runtime v0.175.0 and cli-application 1.26.0. `command.NewStruct(fields)` gives a command or worker fill the `google.protobuf.Struct` of a member of its message, with no import of a protobuf package, which the fill allow list refuses. It refuses objects and lists nested more than 64 levels. The generated CLI names the body member that it refuses before a request, such as `invalid request field "Title": the command takes no such member`; before, it said `invalid request field`. `stego fill sign <fill>` keeps a sign-off that already signs the current evidence with a key that `SIGNERS` lists, writes nothing and says so; `--force` signs such a fill again. | In a fill that must give a `Struct` member, call `command.NewStruct` (see [The imports of a fill](fills.md#the-imports-of-a-fill)). A script that reads the text of a refusal of the CLI reads the member name after `invalid request field`. A script that runs `stego fill sign` to sign again a fill whose sign-off is current, such as with another key, gives `--force`. |
| 3.241.0 | 1.241.0 | 1.241.0 | Runtime v0.176.0, command 1.24.0, worker 0.6.0 and rest-api 4.32.0: a worker can declare `reads`, a compare-only secret can have a limit of wrong attempts, and an entity can declare the fields of its change events. The change events of an entity with no `events` do not change. | None. A worker that only reads an entity can move it from `writes` to `reads`; its fill then uses `<Entity>Reader` (see [Who reads a secret](fills.md#who-reads-a-secret)). |
| 3.242.0 | 1.242.0 | 1.242.0 | rest-api 4.33.0 and postgres-adapter 6.22.0; no runtime change. A service whose history holds the expand step of a seal that postgres-adapter 6.14.0 to 6.20.0 wrote upgrades again: `stego plan --base`, `stego apply --base` and `stego compat` accept the earlier body of that step, with the functions of the seal checkpoints in it, because the release registers its digest as an earlier digest of the same migration. Before, they refused it with ST-GEN-INV38. Every other change of a released body is still refused. With no `idempotency` setting, a create or a patch with a malformed `Idempotency-Key` now gets 400 with the problem type `<problem base>idempotency-key-invalid`, and a key used with another body `idempotency-key-reused`, as a command does; before, the type was `about:blank` with the code `<SVC>-VAL-001`. A client that reads the type of these answers sees the new types. When the ledger of a database is not the history of the release, such as a shared preview database that ran the build of a branch, the migration Job logs a line that names the ledger row, the migration and the remedy. `stego test` now exits non-zero when it records no evidence for a fill, such as for a fill with no test file, a refused import, or a folder under `fills/` whose `fill.yaml` is missing or not valid, so a CI step of `stego test` fails then. A project with no fill folder still passes. | No change is needed: run step 3 with `--base <running tag>`, then the migration Job. A client that tells the faults of a key apart by the problem type reads the new types on a create and a patch. For a refused ledger, read the line of the Job and restore or make again the database that it names. When `stego test` fails with no evidence, correct each fill that its line names, or remove a folder under `fills/` that holds no fill, then run `stego test` again. |
| 3.243.0 | 1.243.0 | 1.243.0 | Runtime v0.177.0 and rest-api 4.34.0. A collection create or patch reads the `Idempotency-Key` header before the body, as a command does: a key that is not one structured string of 1 to 255 characters gets 400 with the problem type `idempotency-key-invalid`, also when the body is not valid, and an absent key that the service requires `idempotency-key-missing`. Before, the body check answered first. `worker.run.failed` and `command.consumer.run_failed` give the cause `fill_json`, `fill_parse` or `fill_canceled` for a fill error of `encoding/json`, of `strconv` or `time`, or of a canceled context, read from its type and never its text; `fill_error` stays for another error. The failure record of a migration Job step that SpiceDB failed gives the cause class of its status code, such as `unavailable`. | A client that sends a malformed key and a body that is not valid now reads `idempotency-key-invalid` first. A dashboard or an alert that counts `worker.run.failed` with the cause `fill_error` also counts `fill_json`, `fill_parse` and `fill_canceled`. A fill that must tell an operator more logs its own context with `log/slog`, names and counts only (see [A failed run of a consuming worker](commands-queries-workers.md#a-failed-run-of-a-consuming-worker)). |
| 3.244.0 | 1.244.0 | 1.244.0 | Runtime v0.178.0 and postgres-adapter 6.23.0. Each process opens a small pool of its own, of at most 4 connections, for the charges of checks of a compare-only secret with `attempts`; a fill that holds the last connection of the main pool no longer makes its check wait 5 s and answer 503. A rerun of a command in the same request, such as after a conflict, does not count again the checks that an earlier attempt counted. `sealed.Compared.Stored` gives the error `sealed.ErrCounted` for a value of a field with `attempts` that a read gave, and no hash. The migration Job adds the columns and the default of `stego_schema.seals` only when they are not there, so it no longer takes an `ACCESS EXCLUSIVE` lock on that table at each run, and the check of the contract step of a seal puts the seal functions of the release in place in its own transaction. | Give the database at least one more connection for each process of the service, and at most 4 more under load, in `max_connections` or the connection limit of the pooler. A fill that calls `Stored` on such a value, such as to compare the hash itself, calls `Matches` instead. |
| 3.245.0 | 1.245.0 | 1.245.0 | Runtime v0.179.0 and typescript-sdk 1.4.0. A command whose JSON body holds a member that its request message does not take gets 400 `bad-request` as before, and now the member `field` of the problem names the member, such as `carrier` or `address.zip`, at most 128 bytes and no value, as a collection write names it. A check of a counted secret whose charge cannot commit, which answers 503, now logs `command.attempts.failed` through the log provider of the runtime, in the same JSON format as each other line, with `stego.action`, `stego.entity` and the cause class `stego.cause` (`unavailable`, `deadline`, `canceled` or `internal`, and from 3.246.0 also `lock_timeout` for a charge that waited 1 s for a lock); any other cause, such as a grant of `attempt_counts` that the database revoked, is `internal`. Before, it was a plain-text line with no cause. Until 3.250.0, a generated service gave its commands and collections no log provider, so the line stayed plain text in a service; from 3.250.0 it is JSON. The TypeScript SDK reads the code of an error answer of the media type `application/problem+json` too, as a command refusal gives it, and `error_codes` takes a code with a dot, such as `shipment.not_draft`; before, `SDKError.apiCode` of a declared refusal was never set. `stego fill sign` with a key that `SIGNERS` does not list still signs, now prints a warning that names the fix, and writes the fingerprint of the key as the signer, not the path of the key file. | A client that reads the problem of a refused command body can read the member in `field`. A log alert on `command.attempts.failed` reads the JSON line and its attributes. To get `apiCode` of a refusal in the TypeScript SDK, list its code under `overrides.typescript-sdk.error_codes`, and build the SDK again. An author outside `SIGNERS` follows [When the author of a fill is not in SIGNERS](../README.md#when-the-author-of-a-fill-is-not-in-signers). |
| 3.246.0 | 1.246.0 | 1.246.0 | Runtime v0.180.0. The runtime writes the value of a field with `attempts` that a read gave only into that field of that row; a fill that gives it to a compare-only field with no `attempts`, or to another row, gets an internal error (500) and the command commits nothing. A rerun of a command does not count again only the checks of the same stored value, so a new value that a reset wrote between two attempts gets its own counts. A charge of a check waits at most 1 s for a lock, and then the command answers 503. A full pool of the charges writes the warn line `command.attempts.pool_saturated`, with no value. | A fill that copies the value of a field with `attempts` to another field or row gives a new value with `sealed.ComparedOf` instead. Alert on `command.attempts.pool_saturated` if you want to know when the pool of the charges is too small. |
| 3.247.0 | 1.247.0 | 1.247.0 | Runtime v0.181.0. The checks of a field with `attempts` of one tenant use at most half of the connections of the pool of the charges at one time, and the checks of all tenants all but one, so the checks of one or two tenants no longer make the checks of other tenants wait and answer 503. A pool of the charges of fewer than 3 connections or with no bound gets the warn line `command.attempts.pool_small` once. The error line `command.attempts.failed` comes at most once in 10 s for each action, entity and cause class, with the new attribute `stego.held_back`. `sealed.CountedBy` is deprecated and binds nothing. `stego fill sign` with a GPG key that `SIGNERS` does not list and that signs with a subkey names the primary key in its warning and as the signer, as `SIGNERS` names it; before, it named the subkey. `stego compat` writes a warning on standard error when the committed `out/.../migrate.go`, or its digest in `.stego/state.yaml`, is not what a new generation of the head gives; the warning changes no fault and no exit status. To generate the head, compat now resolves the registry, which can clone it, and runs `go list`, as `stego plan` does. | A log alert that counts `command.attempts.failed` lines adds `stego.held_back` to its count. Do not call `sealed.CountedBy`. In CI, use `stego plan --base <ref>` as the gate of ST-GEN-INV38, as it generates the head again (see [What compat trusts](compat.md#what-compat-trusts)). |
| 3.248.0 | 1.248.0 | 1.248.0 | Runtime v0.182.0 and kafka-consumer 0.5.0. A service has 1 to 8 subscriptions. The inbox of each subscription reads its topic in its own consumer group, `<service>.<subscription>` by default, with its own Kafka client, and takes its settings by the name of the subscription: `STEGO_KAFKA_CONSUMER_<S>_TOPIC`, `_GROUP` (each with a `_FILE` form) and `_ACCEPT_INFINITE_RETENTION`, where `<S>` is the subscription name in capital letters with `_` in place of `-`. The topic need of each subscription is `<service>-sub-<subscription>`. The worker mode does not start when the environment gives a value to `STEGO_KAFKA_CONSUMER_TOPIC`, `STEGO_KAFKA_CONSUMER_GROUP`, their `_FILE` forms or `STEGO_KAFKA_CONSUMER_ACCEPT_INFINITE_RETENTION`, or when two subscriptions have one group. A base check fault of a column out of place (ST-GEN-INV33) names the column, the column it comes after in the base, and the place to give in the definition of a drop. | For a service with a subscription, [Move the settings of a subscription to kafka-consumer 0.5.0](#move-the-settings-of-a-subscription-to-kafka-consumer-050) before you deploy. |
| 3.249.0 | 1.249.0 | 1.249.0 | Runtime v0.183.0, postgres-adapter 6.26.0 and cli-application 1.27.0. A field of an entity of the base can become unique: declare `unique: true` or a `unique_composite` on it, and a schema change of kind `unique` whose `field` names the field, with an expand step only. Its index migration builds the unique index `CONCURRENTLY`; when two rows of one tenant hold one value, the migration Job stops with a refusal that names the migration, the index and the table, and no value. The schema check of the runtime accepts that index on columns that the release before has, when the index is valid and ready and no column holds a secret, so its pods restart after the step; it now refuses a step unique index that a build left invalid or not ready; `stego compat` refuses a new unique step on a base whose runtime library is before v0.183.0. Checking now also refuses a field that a collection names in its `scope` when it is `computed` or `filled_by`, as it refuses a `default`. The refusals of a ledger that is not the history of the release quote each migration name. | Remove `computed` and `filled_by` from each scope field, as for a `default`. To make a field of a running service unique, such as `name` for `apply`, deploy this release first with no new schema step, then declare the unique step (see [Unique steps](schema-changes.md#unique-steps)); before its Job runs, find and correct the rows of one tenant that hold one value, and do not restart the pods of the release before while the index builds. Before you make a `pii` field unique, read what a 409 tells a writer in [Unique steps](schema-changes.md#unique-steps). A log search for the text of a ledger refusal reads the names in double quotes. |
| 3.250.0 | 1.250.0 | 1.250.0 | Runtime v0.184.0, postgres-adapter 6.27.0 and typescript-sdk 1.5.0. A generated service gives its commands and collections the log provider of the runtime, so `command.attempts.failed` and `command.attempts.pool_saturated` are JSON lines with `stego.*` attributes, as the 3.245.0 row says; before, a service wrote them as plain-text lines. Each other line that the runtime writes with `log/slog`, such as `command: seal of a secret column`, `command: re-seal of a secret column` and `migrate: the step is refused`, is a JSON line too, on standard error, with the event name `command.seal.pass`, `command.reseal.pass`, `migrate.step.refused` or `stego.log` and at most 12 attributes of at most 256 characters under `stego.`, such as `stego.step`; the line of a refused step gives the refusal in its message. Only the runtime names the event of a line: a line of a fill has the event name `stego.log`. The failure record of the migration Job names the fault class, the object, the remedy and the cause class `refused` for a ledger digest refusal (`migration_ledger.digest`) and for a contract step that waits (`schema_change.seal_pending`, `schema_change.backfill_pending`, `schema_change.release_reports` or `schema_change.release_before_running`). The failure record of a start whose database pool did not open (`service.start.database`) names the fault class `database.connection`, `database.settings` or `database.runtime_role`, the object `database`, a remedy and a cause class, such as `connection_closed` or `crash_shutdown` after a restart of the database server. The result of the TypeScript SDK gives `authzRevocation`, `authzRevocationLocation`, `preferenceApplied` and `idempotentReplayed`, and `SDKError.retryAfter` gives the seconds of `Retry-After`, at most 3600. `stego validate` and `stego plan` give a warning for each fill whose sign-off counts only because of a key that the change adds to `SIGNERS` or whose line it changes, against the merge base of the branch and the default branch, or the ref of `--base`; with `--strict` it is a fault. With no base, such as in a CI checkout of one commit, they write a `NOTE`, and `--strict` refuses. `stego fill sign` does not keep such a sign-off. | A log alert or a dashboard that parses the plain-text lines of these events reads the JSON lines and their attributes. An alert on a failed migration Job can read `fault` and `cause`. To write a child or run a command on a new row at once in a browser page, build the TypeScript SDK again and send `authzRevocationLocation` of the create as `authzRevocationAfter` (see [the README of the component](../registry/components/typescript-sdk/README.md)). Run `stego validate --strict --base <base commit of the pull request>` in CI (see [Who signs the fills](../README.md#who-signs-the-fills)), and follow the new `SIGNERS` steps of [The order of a merge](../README.md#the-order-of-a-merge). |
| 3.251.0 | 1.251.0 | 1.251.0 | Runtime v0.185.0. Each process counts the checks of a field with `attempts` whose charge cannot commit, so the call answers 503, in the counter `command.attempts.failed` of its metrics, by `action`, `entity` and `cause`, with no tenant and no value. The counter counts each failed charge, also when the rate limit holds back its log line. The start of the worker mode names the setting of a subscription that it cannot read, such as `STEGO_KAFKA_CONSUMER_<S>_TOPIC_FILE`; before, it named the group setting `STEGO_KAFKA_CONSUMER_<S>_GROUP` for each such setting. | An alert on failed charges can read the counter `command.attempts.failed` in place of a count of log lines. |
| 3.252.0 | 1.252.0 | 1.252.0 | Runtime v0.186.0 and cli-application 1.28.0. A consuming worker whose run fails after SpiceDB denied it a row whose relations the relay has not written yet, such as the row that the run of the create event made a moment before, now gets the outcome `undecided` and the cause `relations_pending` in `worker.run.failed` and `command.consumer.run_failed`, in place of `fill_error` or another class, when the failure comes from that deny. The message goes back to pending with the failure code `relations-pending.<n>.<time>`, the poison count does not count it, and a declared refusal of such a run does not park it, for at most 10 attempts and 5 minutes; then the attempt is classed as before and logs the warn line `command.consumer.relations_pending_past_bound`. `command.NewStruct` also refuses a value of more than 100,000 values in all (`command.MaxStructNodes`), where a map or a list that a value holds at two places counts at each place. A sign-off by a GPG key of `SIGNERS` that is revoked or expired, as its armored block says, no longer qualifies its fill, also when the key signed before it expired. The generated CLI `apply` takes a secret member of a create or a patch, such as a PIN, in the `spec` of a document from a file that only you can read, or from a pipe on standard input, and refuses a file that the group or other users can read, also on standard input, before any request. | An alert or a dashboard on `worker.run.failed` with the cause `fill_error` also reads `relations_pending`: it is not an error of the fill. Alert on a long streak of `relations_pending` for one worker, on the warn line `command.consumer.relations_pending_past_bound`, and on `outbox.oldest.age` of each consumed destination: each tells that the relay does not write the relations of rows. Before the upgrade, run `stego validate`: a fill whose sign-off key is revoked or expired is now unsigned, so sign it again with a valid key of `SIGNERS`. A fill that gives `NewStruct` more than 100,000 values gives a smaller value. Put a secret field of an apply document in a file with mode 600. |
| 3.253.0 | 1.253.0 | 1.253.0 | Runtime v0.187.0 and typescript-sdk 1.6.0. A command or a read whose `Authz-Revocation-After` names the revocation of a write of another user of the same tenant waits for it, as for a write of the caller (recommendation (a) of ST-SUP-Q206, open for the Product owner); a read then answers `Authz-Revocation: unknown`, and the status route still answers only the maker. The warn line `command.attempts.pool_saturated` comes when a count of wrong attempts waits for a slot of the pool of the counts, with `stego.pool.in_use`, `stego.pool.max_open` and the new `stego.pool.waiting`; `stego.pool.wait_count` is gone. Before, the line could not come. The failure record of the migration Job gives the cause of a SpiceDB refusal with the class of its reason, such as `invalid_argument.relationships_exist`. In the TypeScript SDK, `idempotentReplayed` is `true` or `false`, not a text or `null`. `stego plan` runs the SIGNERS check also when the declaration needs add steps, so `plan --strict` refuses there too. The fault of a fill whose key `SIGNERS` does not list says first to sign it with a listed key. | To let a second user act at once on a new row, give it the `Authz-Revocation-Location` of the create (see [Act at once on a row that another user created](commands-queries-workers.md#act-at-once-on-a-row-that-another-user-created)). An alert on `command.attempts.pool_saturated` reads `stego.pool.waiting` in place of `stego.pool.wait_count`. An alert on the failure record that matches the cause `invalid_argument` exactly also matches `invalid_argument.*`. Build the TypeScript SDK again, and compare `idempotentReplayed` with `true`, not with `"true"`. |
| 3.254.0 | 1.254.0 | 1.254.0 | Runtime v0.188.0, command 1.25.0 and rest-api 4.35.0. A field with `attempts` can give `unlock_after`, from `1m` to `24h`: a row at its limit of wrong checks then opens again `unlock_after` after its last counted check, on the clock of the database (decision ST-SUP-Q205 (c)). A field with no `unlock_after` keeps the lock until a new value, as before (decision ST-SUP-Q207 (a)). A second count of the checks since the last match or new value never decays: at 10 times the limit, at most 100, the row stays locked until a new value or a reset. A command can declare `resets_attempts: [<Entity>.<field>]` and reset the counts of a row with a permission of its own, which `stego validate` compares with the schema, and which the runtime refuses to a caller who also holds the permission of another command that writes the entity on that row (404 `denied`); each reset writes an audit row (see [Unlock a row at once](fills.md#unlock-a-row-at-once)). `stego validate` warns of `unlock_after` shorter than `24h` on a secret of `min_length` 6 or less. The migration Job adds the columns `charged_at` and `failures` to `attempt_counts`; the next check of a count that a release before wrote gives it a time, so a locked row stays locked for one window. The wait of a second user for the revocation of a create tells the time when the create completed, in the same tenant only. | No declaration has to change. To let a locked row open again with time, give `unlock_after: 24h`, and a reset command whose permission only a support role has. The checks that pods of the release before charge during the rollout count toward the cap too. |
| 3.255.0 | 1.255.0 | 1.255.0 | Runtime v0.189.0, rest-api 4.36.0, postgres-adapter 6.29.0 and spicedb-authz 1.6.0. In a rolling release that adds a relation or a resource type to `authz/schema.zed`, the relay of the release before leaves each tuple that only the new release can read in pending (failure code `authz-relation-unknown`, `authz-payload-newer` or `authz-type-unknown`) for the relay of the new release, and parks it only after one hour, with the cause `not_understood` (recommendation (a) of ST-SUP-Q208, open for the Product owner); before, it parked such a tuple at once, and the row had no relation. The line and the metric `outbox.parked` name the cause, and the line names the failure code. The failure record of the migration Job names a fault, an object and a remedy for `migrate.open` (`database.connection`), the SpiceDB steps (`spicedb.connection`, `spicedb.schema_refused`, `spicedb.schema_not_served`) and a refused unique or foreign key step (`schema_change.unique_duplicates`, `schema_change.foreign_key_broken`); a refused key source of a start names `authn.keys.load`, `authn.keys.file`, `authn.keys.pem`, `authn.keys.document` or `authn.discovery`. A 409 of a unique index that a unique step of a newer release built names the field on a pod of the release before too. A write that waited with `Prefer: wait=N` answers `Preference-Applied`. `stego plan --strict` also refuses when `stego apply` would create, update or delete a generated file or change the record, or when the declaration needs add steps. | This upgrade is from a release before runtime v0.189.0, whose relay still parks such tuples: after the rollout of a release that adds a relation, resolve the parked messages of the destination `authz` (see [Resolve the parked messages of the destination authz](#resolve-the-parked-messages-of-the-destination-authz)). An alert on `outbox.parked` can read `cause`; add the alert on `outbox.not_understood` of that section; an alert on a failed Job or start can read `fault`. Add `stego drift` to the checks of a pull request, and run `stego apply` and commit before `stego plan --strict` (see [The checks of a pull request](../README.md#the-checks-of-a-pull-request)). |
| 3.256.0 | 1.256.0 | 1.256.0 | Runtime v0.190.0 and command 1.26.0. A field with `attempts` that a command resets with `resets_attempts` is checked only on a row on which the command decided its own permission: the row of its `resource_member`, a row that it read with `GetForUpdate` or `GetForDelete`, or a row that it wrote. A `Matches` on another row, such as a row that a command of another resource type or a command on another row read with `Get`, gives `false`, counts nothing and fails the call with 500 (decision ST-SUP-Q209 (d)). Before, a caller who held the reset and the permission of such a command could check the row with no bound, a reset after each limit. The reset is also refused to a caller who holds, on the row, the permission of a command of another resource type that writes the entity, and `stego validate` refuses such a command whose permission is the reset permission, is not defined on the resource type of the entity, or shares a relation or an arrow with the reset permission there. A field with no reset command is checked as before. The runtime holds a reset field also in code that a generator before command 1.26.0 made. | In a fill that checks a field with a reset on a row other than the resource of its command, read the row with `GetForUpdate` before `Matches`. Run `stego validate`, and define the permission of each command of another resource type that writes the entity on the resource type of the entity, apart from the reset permission. |
| 3.257.0 | 1.257.0 | 1.257.0 | Runtime v0.191.0, otel-tracing 1.20.0, domain-probe 1.1.0 and postgres-adapter 6.30.0. A service writes one access line for each HTTP request (`http.server.request.completed`: the method, the route template, the status and the duration) and each gRPC call (`rpc.server.call.completed`), with or without a collector; the line `command.refused` with the code of each command that answers 400 to 499; `worker.run.completed` for each worker run that committed; and the migration Job writes a line when it starts, when each step starts and ends, and when it ends. A database call that does not fail is now DEBUG, so `db.client.operation.completed` lines of a normal call go off the console. The new setting `STEGO_LOG_LEVEL` (`debug`, `info`, `warn` or `error`; `info` when it has no value) sets the lowest severity of the lines on standard output and standard error; another value stops the start. The WARN and the ERROR access lines of one route and status write at most 10 lines in a minute and then one line with the count of the dropped lines, and the lines of the security class are written at each level. | Nothing to do. To lower the volume of the logs, set `STEGO_LOG_LEVEL` to `warn` in `<service>-config`. A log query that reads `db.client.operation.completed` lines of normal calls needs `STEGO_LOG_LEVEL=debug`. See [Read the logs](operations.md#read-the-logs). |
| 3.258.0 | 1.258.0 | 1.258.0 | Runtime v0.192.0, command 1.28.0, postgres-adapter 6.31.0, rest-api 4.38.0 and cli-application 1.30.0. A command with `resets_attempts` gets the helper `<Command>Reset<Entity><Field>AttemptsByID`, which takes the ID of the row: the runtime decides only the reset permission and the reset guards on the row, and gives the fill no value, so a caller with only the reset permission can reset (decision ST-SUP-Q211 (a)). The schema change kind `relate` gives each row the tuple of a relation that a release adds: the relate job of the controller stages the tuple of each row through the authz outbox after the last pod of the release before stops, and first deletes the tuples of a field or a reference relation on the row, so a former subject loses its access (decision ST-SUP-Q212 (a)). A start that cannot reach SpiceDB fails at the stage `service.start.spicedb` with the fault `spicedb.connection` or `spicedb.settings`, and a start whose ledger lacks a migration of the release names the fault `migration.pending` or `migration.changed`; before, the first gave the stage `component.stego-runtime.constructor[0]` alone. A 503 while the database cannot serve says that the database cannot serve, not the authorization provider. `apply` of the CLI leaves each secret field of a resource that exists out of the write and names it as not compared, as the stored value can differ, so a document with a required secret applies again; `--set-secret FIELD` sends a new value from a private file, only of a field that the document holds. A command of the CLI names the required field that it lacks. | In a release that adds a relation that the runtime writes for each row, declare a relate step, and for a field or a reference check the stored values first (see [Give the rows that are there a new relation](#give-the-rows-that-are-there-a-new-relation)); after an earlier release that added one, declare it in your next release. Use the helper `...ByID` in a reset fill whose caller has no read permission of the row. A script that relied on `apply` to send a secret again adds `--set-secret <field>`. An alert on a failed start can read the new faults. |
| 3.259.0 | 1.259.0 | 1.259.0 | Runtime v0.193.0 and browser-telemetry 1.4.0. A Provision or a Retire of a tenant whose change of the tenant list meets a database that cannot serve now, such as a server in recovery (SQLSTATE 57P03) or a lost connection before the COMMIT, answers 503 with the code `unavailable` and `Retry-After`. Before, it answered 500 `internal`. A COMMIT whose outcome is not known still answers 500. The browser telemetry runtime sends nothing on a page that has no `stego-runtime-config` meta element, also when the caller gives `sampleRatio`. Before, that option enabled traces, logs and metrics on such a page. | A client that provisions tenants tries again a 503 after `Retry-After` with the same `Idempotency-Key`. A page that uses `createBrowserTelemetry` outside a generated backend puts one `stego-runtime-config` meta element in its head to enable export. |
| 3.260.0 | 1.260.0 | 1.260.0 | Runtime v0.194.0, otel-tracing 1.21.0 and browser-telemetry 1.5.0. The browser telemetry relay refuses traces when the deployment sets the trace ratio to 0, as it refuses logs and metrics that are off, and drops each browser span whose trace ID the ratio sampler of the browser runtime does not sample at the deployment ratio. Before, it forwarded such spans to the collector. `stego compat` and `stego plan` refuse a release that adds a relation that the runtime writes for each row of an entity of the base, such as `relation tenant: tenant`, with no relate step, and suggest the relate step; they read the schema of the base at its commit. The runtime changes only the names of two tests. | A release that adds such a relation declares a relate step (see [Give the rows that are there a new relation](#give-the-rows-that-are-there-a-new-relation)). A page that calls `beginTrace` gives it a random trace ID only. |
| 3.261.0 | 1.261.0 | 1.261.0 | Runtime v0.195.0, otel-tracing 1.22.0, rest-api 4.39.0, browser-backend 4.15.0, controller 1.28.0 and grpc-application 2.5.0. The runtime and the generated tracing move to OpenTelemetry Go v1.47.0, which fixes GO-2026-6974. Each JSON line on standard output and standard error has one form: the timestamp in UTC with nanoseconds, `severity`, `service.name`, `event.name`, `message` and the fields under `attributes`, each with the prefix `stego.` or a name of the semantic conventions for HTTP and RPC (`http.route`, `http.response.status_code`, `rpc.method`, `error.type`). Before, the access lines had their fields at the top level and a timestamp of the local zone, the worker events had theirs under `fields` with no prefix, the failure record had its fields at the top level, and several lines had the event name `stego.log`. Each line of the runtime now has an event name of its own, and the line of the HTTP or gRPC listener is `service.listening`. The count line of dropped access lines comes at the end of the minute also when no later request of its route and status comes. A consumer run that waits for the relations of a row (cause `relations_pending`) is a WARN `worker.run.failed`; before, an ERROR. A 503 of the CRUD routes has the problem type `service-unavailable`; before, `internal-error` (the code does not change). The failure record of a browser service names a fault, an object, a remedy and a cause. | Change each log query, alert and dashboard that reads a field of a line: read it under `attributes` with its new key, such as `attributes."stego.worker"`, `attributes."http.route"`, `attributes."stego.stage"` or `attributes."stego.dropped"`, and the time in UTC. An alert on ERROR `worker.run.failed` no longer fires for a run that waits for relations; alert on `relations_pending` separately if you need it. A client that reads the problem type of a 503 accepts `service-unavailable`. During the rollout, the pods of the old release still write the old shapes: the fields of an access line at the top level, such as `http.route`, the fields of a worker event under `fields` with no prefix, such as `fields.worker`, and a timestamp with the offset of the local zone. Thus a query that reads only `attributes` does not find the lines of the old pods. Until the last pod of the old release stops, make each query read both shapes, such as `attributes."http.route"` or `http.route`, and compare the times as instants, not as text. After the old release stops, remove the old shape from the query. See [Read the logs](operations.md#read-the-logs). |
| 3.262.0 | 1.262.0 | 1.262.0 | Runtime v0.196.0 and otel-tracing 1.23.0. Each line of one process names one `service.instance.id`: the runtime of the service takes the identity of the HTTP telemetry. Before, the access lines and the lines of the runtime of one process named two identities. At the trace ratio 1 the browser telemetry relay keeps each span, as the browser runtime samples each trace ID there; before, it dropped a span whose trace ID words XOR to `0xffffffff`. `stego compat --base` and `stego plan --base` also refuse a new relation from the caller of the create on an entity of the base, a new relation of a field or a reference on a `shared` or `system` entity of the base, and a new `authorization` schema with no relate step for each relation that it gives the rows of the base. | A log query that joins the lines of one process on `service.instance.id` now finds each line of the process. When `stego compat` refuses a new relation that no relate step can give, give the permission another path. See [The check against the base](schema-changes.md#the-check-against-the-base). |
| - | - | STEGO commit 955d242c7 of pull request #506 (the archetype versions stay 3.262.0, 1.262.0 and 1.262.0) | kubernetes-service 1.31.0 and kubernetes-workload 1.1.0, which only browser-service holds, or a declaration that selects them. Each label and annotation key that STEGO writes starts with `stego.jsell-rh.github.io/` and not with `stego.dev/`: `config-sha256`, `allocator`, `allocation-profile`, `allocation-network-endpoints`, `network-spec-sha256` and `service-account-<alias>`, and the capability paths of the namespace allocator. The admission policies and the allocator select only the new keys. A namespace that an allocator of an earlier release made keeps the old labels, and loses the protection of the policies and the ownership of the allocator. The Pods restart once, because the key of the configuration digest annotation changes. | [Upgrade over the old label keys](#upgrade-over-the-old-label-keys) |
| 3.264.0 | 1.264.0 | 1.264.0 | Runtime v0.198.0, otel-tracing 1.25.0, browser-backend 4.17.0, rest-api 4.41.0 and command 1.30.0. A database that takes no new connection (SQLSTATE 55000 at connect, such as after `ALLOW_CONNECTIONS false`), a session that the server ended as idle (57P05) and a server with no memory or disk now (53000, 53100, 53200) give 503 with `Retry-After` and the code `unavailable`; before, 500 `internal`. Each 503 has the problem type `service-unavailable`, also from the command runtime, the query runtime and the tenant check; before, those had `unavailable` or `undecided` (the codes do not change). The access line of a declared command route, such as `/jobs/{job_id}/status:convert`, carries `http.route`. A browser service takes 1 to 15 entries in `apis`; before, 1 to 8. A retype from `int32` to `int64` with the same bounds on both sides, also with no `max`, passes the checks, also for a field that `patchable` names: the release of the expand step holds the field to the `int32` range until the contract step (see [Widen an int32 to an int64](schema-changes.md#widen-an-int32-to-an-int64)). `stego compat` runs the declaration checks of `stego validate` too, and exits 1 for each of their errors (rule `ST-DECL-UC01`). | A client or an alert that reads the problem type of a 503 accepts `service-unavailable` in place of `unavailable` and `undecided`, and reads the `code` for the cause. A log query by `http.route` now also finds the lines of command routes. A CI job that runs `stego compat` gets the faults of validate too. |
| 3.265.0 | 1.265.0 | 1.265.0 | Runtime v0.199.0 and postgres-adapter 6.32.0. The counts of wrong attempts of a compare-only field with `attempts` go with their row (decision ST-SUP-Q216): a delete of a row deletes the counts of its fields in the transaction of the delete; the retire of a tenant deletes each count of that tenant, and still no row of an entity; the contract step of a drop deletes the counts of the dropped field or entity in each tenant of the tenant list. Before, each count stayed in `attempt_counts` after its row was gone. The ledger accepts the digest of the contract step of a drop that an earlier adapter applied. | None. A count that an earlier release left for a row that it deleted stays until the retire of its tenant. See [Limit the wrong attempts](fills.md#limit-the-wrong-attempts). |
| 3.268.0 | 1.268.0 | 1.268.0 | Runtime v0.199.0 and rest-api 4.42.0. A create, its replay, a read, a list, an update and a patch of a collection in envelope mode answer an `int64` field exactly, also above 2^53 (9007199254740992). Before, the value went through a float64: 9007199254740993 was answered as 9007199254740992, and 9223372036854775807 as 9223372036854776000 (walkthrough 27, W-PREC). A number inside a `jsonb` field is now answered exactly too, as it is stored. The stored value was always exact. | None for a Go client, the Go SDK or the CLI, which read the exact number. The generated TypeScript client refuses a number above 2^53 with `invalid_response`, before and after: keep such values in a field of type `string`, or read the body with a parser that keeps big integers. |
| 3.269.0 | 1.269.0 | 1.269.0 | Runtime v0.202.0. The WARN line `command.database.unavailable` names `stego.sqlstate_class`, the class of the SQLSTATE only, such as `53` for a full disk or no memory of the database (see [Alert on a full disk or no memory of the database](operations.md#alert-on-a-full-disk-or-no-memory-of-the-database)). `stego compat` exits 2 with the cause class `fill` or `declaration` when the checks of `stego validate` cannot run for a cause other than the registry, such as a `fill.yaml` that does not parse; before, it said `No fault`. A fill name of a slot binding outside the fill-name form is not read, and the fill manifest of a slot binding is read inside the project folder only. | An alert on a full disk or no memory of the database can read `stego.sqlstate_class`. A CI job that runs `stego compat` fails on a fill manifest that does not parse. A fill folder of a slot binding that is a link out of the project folder stops the checks: make it a folder of the project. |
| 3.270.0 | 1.270.0 | 1.270.0 | Runtime v0.202.0, rest-api 4.43.0 and browser-backend 4.18.0. An update, an upsert of a stored row and a patch compare a `jsonb` field with `writable: create` or `never` with each number as its exact value. Before, the compare went through a float64, so a value that differed from the stored one only above 2^53, such as 9007199254740992 for 9007199254740993, was taken as the stored value: the write answered 200 and stored the stored value. Now it answers 400 with a validation entry that names the field. The same value in another form, such as `1.0` for `1` or `25e-1` for `2.5`, is still the stored value. A browser backend keeps 8 permits for `/auth/*` and for the assets and documents that it serves itself. Before, slow APIs could hold each of its 16 permits, and a login, a sign-out and the assets got 503 until an API answered. | None. A client that sends back the value it read gives the stored value. |
| 3.271.0 | 1.271.0 | 1.271.0 | Runtime v0.203.0 and spicedb-authz 1.7.0. The runtime holds each change of v0.202.0, and the setting `STEGO_SPICEDB_CA_FILE`: it names a PEM file of certificate authorities that the connection to SpiceDB adds to the system roots, for a SpiceDB whose certificate a private authority signs, such as a CA issuer of cert-manager (decision ST-SUP-Q217 (a), ST-SUP-RP14-LC14). The api, worker and controller modes and the migration Job read it, and the generated Deployments and the migration Job take it from the ConfigMap. A file that holds no PEM certificate, a file that other users can read or that its group can write (such as the Kubernetes default mode 0644), or a value together with `STEGO_SPICEDB_INSECURE_LOOPBACK=1`, stops the start with the stage `service.start.setting.spicedb-authz.STEGO_SPICEDB_CA_FILE`. With no value, the connection verifies with the system roots, as before. The process reads the file once, at the start. | None for a SpiceDB that a public authority signs. For a private authority, set `STEGO_SPICEDB_CA_FILE` in the ConfigMap, and mount the file with the mode 0440 or 0400 on each Deployment and on the migration Job. When the authority changes, restart the pods. See [Trust a SpiceDB that a private CA signs](delivery.md#trust-a-spicedb-that-a-private-ca-signs). |
| 3.272.0 | 1.272.0 | 1.272.0 | The Go module path of STEGO and of its runtime library changes from `github.com/jsell-rh/stego` to `github.com/910-software-solutions/stego`, because the work moved to the repository github.com/910-software-solutions/stego. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.203.0 at h1:xRcbNj2gfrnY2gKw0mM02tbltv7nrBr5MWbqvRd2EAI=. The runtime code is the code of 3.271.0. The generated code imports the new path. The trusted workflows of the Assuring attestations are the workflows of the new repository. Their predicate types do not change: they are names, and they stay `https://github.com/jsell-rh/stego/assure/proof-run/v1` and `https://github.com/jsell-rh/stego/assure/release-decision/v1`. The label and annotation prefix `stego.jsell-rh.github.io/` does not change. | Change each import and the `require` line of `go.mod` of the service from `github.com/jsell-rh/stego/registry/runtime` to `github.com/910-software-solutions/stego/registry/runtime`, also in your fills. Then run `stego apply`, and then `stego deps`: `stego deps` refuses to run while the generated code is not current. Keep the version of the `require` line as it is. `stego apply` and `stego deps` write the version that the archetypes pin, also when the old version has no tag under the new path. `stego deps` removes the old lines from `go.sum`; check that no line of the old path stays. Do not mix the two paths in one service: Go takes them as two modules. The old tags, up to `registry/runtime/v0.202.0`, stay on `github.com/jsell-rh/stego`, so a service that stays on an earlier release still builds. The old path gets no new runtime versions: move to the new path before your next runtime upgrade. Do not take a new version from the old path, because the old repository is not the source of STEGO any more. A verifier of the Assuring attestations trusts the workflows of the new repository. |
| 3.273.0 | 1.273.0 | 1.273.0 | Runtime v0.204.0 and oidc-auth 0.2.0. oidc-auth takes the setting `accept_id_token` (`true` or `false`, `false` by default): with `true`, the verifier accepts an OpenID Connect ID token as the bearer, for a web client and an API that share one client ID at a provider that gives no JWT access token, such as tsidp (decision ST-SUP-Q218 (b)). It accepts a token that is marked as an ID token (`nonce`, `at_hash`, `c_hash` or the payload `typ` `ID`) only when its `aud` is exactly the `audience` (a string, or an array of that one member) and its `azp`, when present, is the `audience`; a payload `typ` may then be `Bearer` or `ID`. A token with no marker is checked as an access token: its `aud` must hold the `audience`. So the backend-for-frontend must send a `nonce` in every authorization request. A logout token (`events`) is always refused, every other check stays, and access tokens do not change. With no setting, each ID token is refused, as before. No environment variable turns it on. jwt-auth and rh-sso-auth do not change. | None. To accept ID tokens, set `accept_id_token: true` under `oidc-auth` in `service.yaml` only when the `audience` is the client ID of the web client. Send a `nonce` in every authorization request, keep the ID token on the server side and its lifetime short, and use POST for an RP-initiated logout or leave out `id_token_hint`. The browser-backend that STEGO generates sends the access token, so the opt-in is for a backend-for-frontend that STEGO does not generate. See [Accept an ID token as the bearer](operations.md#accept-an-id-token-as-the-bearer-oidc-auth). |
| 3.274.0 | 1.274.0 | 1.274.0 | Runtime v0.204.0, rest-api 4.44.0 and command 1.31.0. A 400 for a value out of the bounds of an integer field gives the bound as an integer, such as `number must be at most 2147483647` in the validation entry of a collection write and `more than max 2147483647` in the reason of a command. Before, it gave the bound as `2.147483647e+09` (walkthrough 28, MSG-MAX). A bound of a `float32` or a `float64` field does not change. `stego validate` and `stego plan` give the warning `worker-relation` for a worker whose permission on its resource type, or on the type of an entity that it writes or reads, does not reach its relation `tenant#worker_<name>` (walkthrough 28, CHK-WREL). | None. A client that matches the text of the message accepts the new form. For a `worker-relation` warning, add the arm `tenant->worker_<name>` to the permission, as the warning says. |
| 3.275.0 | 1.275.0 | 1.275.0 | Runtime v0.206.0. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.206.0 at h1:bZPMRT7stxVW4w0BN0Z/lMf4ypiW90UWocm9VmqvwJU=. The runtime code works as the code of v0.204.0. Only a test and a comment of the lease package change: the test of ST-SUP-RP09-LC06-T05 now ends the context while the renew statement waits on the lease row in the database, and accepts the next token in the holder and in the released row, because the UPDATE of that renew can commit on the server after its client stopped. The comment of the renew branch of `Hold` says that the release also tries the next token after a renew that failed with no answer. | None. |
| 3.276.0 | 1.276.0 | 1.276.0 | Runtime v0.207.0 and postgres-adapter 6.33.0. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.207.0 at h1:43/jGJ7ihN3x89zFEax/jlaNLVvo+GprEMXMSZFQ4Ns=. The seal job and the re-seal job pass over each tenant of the tenant list, also a retired tenant, whose rows a retire keeps, so the contract step of a seal runs after a retire and no clear value of a retired tenant stays; before, the contract refused for ever after a retire (decision ST-SUP-Q219 (a), walkthrough 29 SEAL-RETIRE). Before the seal job trusts a completed pass, or goes on with a pass after its last tenant, it reads each tenant that the pass went over for a row with a clear value and no sealed value, and starts a new pass with the warn line `command.seal.clear_left` when it finds one, so a pass of an earlier runtime that skipped a retired tenant is done again. The seal and re-seal statements of postgres-adapter 6.33.0 read a row with the zero UUID too. The job `worker-tuples` of the controller gives each active tenant the tuple `tenant#service` that SpiceDB does not hold when the schema declares the relation `service` of the type `tenant`, so a check through `tenant->service` passes in a tenant provisioned before the release that added the relation (decision ST-SUP-Q220 (a), walkthrough 29 RELATE-TSVC). The refusal of a seal contract with rows in clear names runtime v0.207.0 and postgres-adapter 6.33.0. | Take the runtime and the generated code together (`stego apply`, `stego deps`): see [A seal open across the move to runtime v0.207.0](#a-seal-open-across-the-move-to-runtime-v02070). With a seal open, the first run of the seal job after the move can start a new pass, which also checks the rows of the retired tenants. Remove an earlier key of the ring only after a complete re-seal run of v0.207.0 with `left=0` ([operations.md](operations.md)). A service whose schema declares `tenant#service` gets one touch and one audit row `reconcile-worker-tuples` for each active tenant that lacks the tuple, at the first run of `worker-tuples`; see [The tuple of the tenant and its service](#the-tuple-of-the-tenant-and-its-service). |
| 3.277.0 | 1.277.0 | 1.277.0 | Runtime v0.208.0 and otel-tracing 1.26.0. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.208.0 at h1:KRuGX6yffXzh3aegaCvtCJl8l7YeHJ5wH4nPXVuYWHo=. The local access line `http.server.request.completed` of a request with a status of 400 or more holds the fixed code of the answer as `stego.error_code`, also for an answer before the router: the 401 of the authentication gives its code, such as `SVC-AUT-001`, and the tenant check `tenant.not_provisioned`, `unavailable` or `internal`. Before, such a line had only the status. The code is never a value of the request. | None. A log query or an alert can filter on `stego.error_code` to find why a request was refused. |
| 3.279.0 | 1.279.0 | 1.279.0 | Runtime v0.209.0, command 1.32.0 and worker 0.7.0. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.209.0 at h1:i8l5KpReS3EgcfZdFGEAF6C20a5XkseZ3ISPMNQueVU=. A command or a worker can declare `creates_with_children: true`: a reference to a row that a `Create` of the same attempt wrote is then decided by the record of that create, with no call of SpiceDB, when validate proved it from the schema by the union-subset rule, and only while SpiceDB serves the schema of the release (decision ST-SUP-Q221 (b), ST-SUP-RP10-LC59, ST-DECL-INV108; erp-demo G8). Validate refuses the key on a query, and on a command or a worker whose schema proves no reference, and warns `new-reference-decided` of each reference that it cannot prove. The migration job of such a service reads the schema back after `authorization_schema_served` and fails at the new step `authorization_schema_read_back` (fault `spicedb.schema_read_back`) when SpiceDB serves another schema. The runtime library takes the SpiceDB schema compiler (`github.com/authzed/spicedb` v1.57.1, which fixes GO-2026-6992), so `go.sum` of a service gains its modules: a binary of the command and service packages grows from 31.0 MB to 45.6 MB (324 to 426 non-standard packages, 118 to 307 modules in the build list) and its start from 50.5 ms to 85.8 ms (4.5 MB to 6.2 MB of heap). The compiler package alone gives 45.6 MB, so importing narrower schemadsl packages saves almost nothing; the modules have permissive licenses. | Take the runtime and the generated code together (`stego apply`, `stego deps`). With `creates_with_children`, the generated `runtime.go` gives the schema text to the parts (`SchemaText`) and to the migration job (`Schema`). With no `creates_with_children`, the generated code and each decision stay the same; only `go.sum` gains the modules of the schema compiler. See [Write a child at once after its parent](commands-queries-workers.md#write-a-child-at-once-after-its-parent). |
| 3.279.0 | 1.279.0 | 1.279.0 | `stego validate`, `plan` and `apply` refuse a declaration in which two entities name the same `resource_type`, with the rule `resource-type-shared` at the second entity (ST-DECL-INV107). The SpiceDB object of a row is its resource type and its tenant-qualified ID, with no part that names the entity, and a fill chooses the ID of a new row, so a row of one entity with the ID of a row of the other, in the same tenant, took that row's relationships and grants. The runtime and the object IDs do not change, so a service whose entities each have a type of their own needs no change and no data migration. | Only for a declaration that the rule refuses: such a service cannot take this release yet, and `stego compat` and `stego plan` refuse a change of the resource type of an entity of the base (ST-GEN-INV41); see [Give each entity a resource type of its own](#give-each-entity-a-resource-type-of-its-own). |
| 3.281.0 | 1.281.0 | 1.281.0 | Runtime v0.211.0 and query 1.8.0. It holds each change of runtime v0.209.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.211.0 at h1:17Y3HdYrIId5itlv83m30+ZC/P57LE8drqqY78HLKo8=. A read of an entity with a `pii` field and a `jsonb` field answers again. Before, each read, list and query fill `List` or `Get` of such an entity answered 500, because the read audit could not encode the value of the `jsonb` column (erp-demo G11). The read audit now converts each value by the declared type of its column: a `jsonb` field is its JSON value, which the audit redacts at any depth, a `bytes` field is the standard base64 text of its bytes, also when the bytes are JSON text, and NULL is null. The generated code gives each entity with a `pii` field the new `query.Spec.Types`; `query.NewEntity` refuses such an entity when a column has no type or an unknown type, so the service does not start. A value that is not of its declared type fails the read with no result and an error that holds no value. A query fill that ends with 500 writes one error line `query.fill.failed` with the query and a fixed cause class, and no error text, value or ID (at most one line for each query and class in ten seconds, with `held_back`). | Take the runtime and the generated code together (`stego apply`, `stego deps`). A hand-written `query.Spec` of an entity with a `pii` field must give `Types` for each column. You can move a field that you changed to text as a workaround back to `jsonb` after this release. An alert can filter on `query.fill.failed`. |
| 3.283.0 | 1.283.0 | 1.283.0 | postgres-adapter 6.34.0 and rest-api 4.45.0; the runtime library does not change. A string field with a `max_length` over 500 characters has no search index, and a list neither searches nor orders it: its value can pass the 2,000 bytes of an index entry in UTF-8, and before, a create of a value over about 2,700 bytes, such as 4,000 letters or 1,000 characters of four bytes, failed with 500 (erp-demo G10, decision ST-DECL-Q50). A `search` or an `orderBy` that names such a field answers 400 with a detail that names the field. The new field setting `searchable: false` takes any string field out of the search, its order and its index; `stego validate` refuses `searchable: true` on a field with a `max_length` over 500. A string with no `max_length` keeps its search index. The new relax item `searchable` drops the search index of a field at the contract step of the relax. `stego compat` refuses a head whose base ran a postgres-adapter before 6.34.0 and has such a field on a listed entity, such as `description` (`max_length: 1000`) of the example `user-management`, until the head declares that relax. | Find the clients that search or order such a field, and move them to another field first. Then declare a relax with the item `searchable` for each such field at expand, and its contract step in a later release (see [Drop the search index of a long text field](#drop-the-search-index-of-a-long-text-field)). |
| 3.286.0 | 1.286.0 | 1.286.0 | Runtime v0.212.0. It holds each change of runtime v0.211.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.212.0 at h1:lTad1QTHXYnEyft/pzXQcZ++I/6fk8SSUl9TkPP4+Zs=. Only tests of the runtime change: the schema test of the authz package reads the stale revision on each run (ST-SUP-RP06-LC05-T06), and a test of a reference that the record of a create decides asks for the exact refusal not found (ST-SUP-RP10-LC59-T16), and the read audit test of a value of another type than its declared one asks for the exact error and for no result also when the fill does not return the error (ST-SUP-RP11-LC08-T06). The behavior of a service does not change. | Do not retire a tenant during the rollout of a release that adds the relation `service` of the type `tenant`: see [The tuple of the tenant and its service](#the-tuple-of-the-tenant-and-its-service). |
| 3.287.0 | 1.287.0 | 1.287.0 | Runtime v0.214.0, browser-backend 4.19.0 and typescript-sdk 1.7.0. It holds each change of runtime v0.212.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.214.0 at h1:Fxfxf1VUfimeh+ufWoUt8Sj5/pj08db85nrw0QxYWrA=. A start that refuses a setting gives the failure record the fault `setting` (`browser.settings` for the browser backend), the variable and a remedy that says what is wrong; the SpiceDB connection remedy names `STEGO_SPICEDB_CA_FILE`. The tenant gate writes the warn line `command.database.unavailable` with the SQLSTATE class when it answers 503 or Unavailable. The TypeScript SDK takes a string member with a pattern and does not check the pattern in the browser. | Run `stego apply` and `stego deps`. |
| 3.288.0 | 1.288.0 | 1.288.0 | Runtime v0.215.0, query 1.9.0 and rest-api 4.46.0. It holds each change of runtime v0.214.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.215.0 at h1:/GkOIpNwATPEvARzCOEVEDm9nnYVU8nKAtICzCYbBr8=. The query runtime refuses a filter and an order on a string field out of the search (`searchable: false`, or a `max_length` over 500 characters with no `searchable` setting) with `query.ErrBadRequest`, and the error names the field. Before, only the generated list handler refused such a field, so a query fill that gave a client's filter or order to `List` could filter or order by a column with no search index (security review sec-22, I2). The generated entity declarations give the new `query.Spec.Unsearched`. The scope and the implicit fields of a collection stay usable in its list. | Find each query fill that filters or orders a list by such a field. Move it to a searched field, or give the field `searchable: true` when its `max_length` is 500 or less. |
| 3.290.0 | 1.290.0 | 1.290.0 | postgres-adapter 6.35.0; the runtime library does not change: it stays at v0.215.0. It holds each change of runtime v0.215.0 too. The page statements of the seal job, the relate job and the re-seal job order the rows of a tenant by the uuid column of their ID. Before, they ordered by the text of the ID, so PostgreSQL read and sorted each row of the tenant for each page: about 1 s for each page at 2 million rows, and above about 20 million rows the statement passed its 10 s limit and the seal did not complete. Now the primary key index gives each page with no sort. Each pass of a job reads the same rows as before. | None. |
| 3.291.0 | 1.291.0 | 1.291.0 | kubernetes-service 1.32.0, which only browser-service holds; the runtime library does not change: it stays at v0.215.0. The namespace allocator returns ErrPending, so that its caller observes the allocation again, when it writes a binding again into a namespace that it did not create in this call, or next to a binding of an earlier call. Before, two calls of Ensure for the same name could interleave so that the second call read the namespace as absent, wrote a removed binding again and returned nil. | None. A caller already calls Ensure again after ErrPending. |
| 3.291.0 | 1.291.0 | 1.291.0 | `stego validate`, `plan` and `apply` refuse a unique field, a `unique_composite` and the upsert key of a collection (with its scope and implicit fields) whose columns can hold more than 2,000 bytes together, with the rule `key-bytes` at the first field of the key (ST-DECL-INV112, decision ST-DECL-Q52 (a)). Each string counts 4 bytes for each character of its `max_length`, and on a pooled service the tenant column, which leads the index of an owned entity, counts 255 bytes, so a unique string of an owned entity can have a `max_length` of at most 436. A string with no `max_length` counts as 0 bytes. They also refuse a field of type `bytes` or `jsonb` in such a key, because its value has no bound. Before, only each string alone was checked against 500 characters, so a write of long values, such as two strings of 500 four-byte characters in one `unique_composite`, passed the 2,704 bytes of a PostgreSQL index entry and failed with 500. `stego compat --base` and `stego plan --base` give the fault ST-GEN-INV43 for such a key of the base that the head keeps. The generated code and the runtime do not change. | Only for a declaration that the rule refuses: before the first release, give the string fields of the key smaller `max_length` values, or take fields out of the key. For a key of the base, add new fields that fit in its place, and drop the fields that do not with a schema change of kind `drop`. |
| 3.295.0 | 1.295.0 | 1.295.0 | Runtime v0.216.0 and postgres-adapter 6.36.0. It holds each change of runtime v0.215.0 and of 3.291.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.216.0 at h1:aH5GOD3hC+5oU8NlFinztkCn46UsJC+CkNcDKoWAvio=. A failed connect to the database gives the error `database connection failed` from the pool of `OpenDatabase` and `tenant: the database connection failed` from the pools of the api, worker, relay, audit, charge and migration modes and from the listener session of the outbox (`tenant.Open`, `tenant.OpenOwner` and `pgconn.Listen` of the runtime, `tenant.ConnectFailure`), with `: SQLSTATE <code>` when the server refused the connection. Before, the error was the pgx error: its text named the user, the database and the host, and its `Config` field held the password. The chain of the new error holds only a `*pgconn.PgError` with the SQLSTATE and no message, and the errors of the standard library that class the cause, such as `syscall.ECONNREFUSED`, `io.ErrUnexpectedEOF` and the end of the context, so `errors.As` still finds the code, `tenant.Unavailable` reports the error as before, and the failure record keeps its cause class. A connection URL with a `@` after its user info, in a host or in the database name, is refused with `invalid database configuration: the connection URL holds a character that it does not encode` before any DNS lookup: pgx ends the user info at the first `@` before the first `/`, so a `@` or a `/` of a password that the URL does not encode moved the rest of the password into the host name or the database name. | Encode each `@` and `/` of the user, the password and the database name of `DATABASE_URL` (`%40`, `%2F`). Change an alert or a log query that matches the text `failed to connect to` of a database error, or the message of the server in it. |
| 3.296.0 | 1.296.0 | 1.296.0 | Runtime v0.217.0, rest-api 4.47.0 and idempotency 0.4.0. It holds each change of 3.295.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.217.0 at h1:hTPIvpKJ34xXPqB2s6L8cTrXJlS7uPtU8iplGbfL2B8=. A dead letter of the outbox keeps the failure code of the last attempt of its handler when its attempts run out, and `DeadLetter.Cause` gives the cause class of the park, such as `attempts_exhausted`. Before, the failure code of such a dead letter was `attempts-exhausted`. The migration adds the nullable column `park_cause` to `stego_outbox.messages` and changes no row; a message that an earlier release parked gives the class of its failure code, and `not_understood` for the codes `not-understood`, `authz-payload-newer`, `authz-relation-unknown` and `authz-type-unknown`. The relay function `stego_outbox.move` gets an overload of thirteen arguments with the cause; the move of twelve arguments stays as a move with no cause, so a worker of an earlier release moves its messages during the rollout, and a migration Job of an earlier release that runs again over this one replaces only that move. A read by an ID that is not a UUID answers 404 with the detail `<Entity> not found: the id is not a UUID`. Before, the detail quoted the text of the request, such as `Memo with id 'abc' not found`. A read by a UUID that no row has keeps the detail `<Entity> with id '<id>' not found`. The idempotency package gives the purge job of the runtime library: `NewPurgeJob` returns `*idempotency.PurgeJob` of the runtime, which has no `Interval` or `Purged` field, and `Run` returns `context.Canceled` when the service stops. | Change an alert, a report or a fill that reads `attempts-exhausted` in the failure code of a dead letter: read `DeadLetter.Cause` for `attempts_exhausted`. None else, unless a client reads the detail of a 404 for the text that it sent: change such a client to read the status and the code. A fill that sets `Interval` or `Purged` on the purge job does not compile: read `Runs`, `Failures` and `Health` of the job. |
| 3.297.0 | 1.297.0 | 1.297.0 | The generated code only; the runtime library does not change: it stays at v0.217.0. It holds each change of 3.296.0 too. A service with tenant provisioning whose schema declares no `list_tenants` no longer registers `GET <base path>/stego/tenants` on its router, and its runtime wiring no longer exempts that route from the tenant check: the operation-to-permission table holds no entry of the tenant list, so the router holds no route that the table lacks (ST-SUP-RC29-OC15, decision ST-SUP-Q234 (a)). The request now answers 405 with `Allow: POST` in the problem form of the service, from the router, because the route of that path takes only POST (before, it answered 405 in plain text from the service routes); an unauthenticated request still answers 401. A schema with `list_tenants` keeps the route as before. | Run `stego apply`. None else. |
| 3.298.0 | 1.298.0 | 1.298.0 | postgres-adapter 6.37.0; the runtime library does not change: it stays at v0.217.0. It holds each change of 3.297.0 too. A connection URL with no user info (a `/` before the first `@`) that holds a `@` in any part, its query too, is refused with `invalid database configuration: the connection URL holds a character that it does not encode` before any DNS lookup. Before, such a URL was cut at its first `?`, so a password that the URL does not encode with a `/` and then a `?` in it, such as `postgres://user:5432/a?b=c@host/db`, was not refused: pgx read `user` as the host, and the rest of the password went into the database name and the query, which the server log shows (security review sec-46c, L1). A URL with user info is refused the same way for each `@` after the one that ends its user info, its query too. Before, it kept a `@` in its query, so a password that the URL does not encode with a `@` and then a `?` in it, such as `postgres://app:Xy@k9?Qz@host/db`, was not refused: pgx read `k9`, a part of the password, as the host name and sent it to the resolver, and the server log showed the rest (security review sec-62, L1). A `@` in a query value, such as `?user=name@server` or `?application_name=a@b`, is now refused in each URL. | Encode each `@` in the query of a `DATABASE_URL` (`%40`), and each `@` and `/` of the user and the password. |
| 3.299.0 | 1.299.0 | 1.299.0 | Runtime v0.218.0, rest-api 4.48.0, query 1.10.0, typescript-sdk 1.8.0, go-sdk 2.4.0 and browser-backend 4.20.0. It holds each change of 3.298.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.218.0 at h1:fihUWFytHme+jqJI1cw6o+ryz3BQxwuK68l5llo5Urw=. The requests of one caller that name one revocation in `Authz-Revocation-After` share one wait, which uses one place of each waiter limit (by default 100 in all, 10 of one tenant, 4 of one caller) and one poll, so a page of many reads of one new object shows it after the relay; at most 16 requests share one wait, and a request past them finds no place. The API prefix of the browser backend lets the reads of one session for one revocation share one wait slot (at most 6), and answers a request that gets no slot while its revocation is pending with the same 503 `revocation_pending` itself; before, it sent such a request with `Prefer: wait=0`, and its read answered 404. A read, a list or a write that finds no place while its revocation is still pending does not run and answers 503 with `Retry-After: 1`, `Authz-Revocation: pending` (`unknown` for a revocation of another caller) and the problem code `revocation_pending`; gRPC answers `Unavailable` `revocation_pending`. Before, a read answered 404 with `Authz-Revocation: pending`, and a write was decided as with no header. The OpenAPI document gives this 503 on each operation that takes `Authz-Revocation-After`. The browser client gives `apiCode` `revocation_pending` with `retryAfter` 1, and the Go SDK gives `RevocationPending` and `RevocationPendingCode`. `authz.RevocationStatus` has the new field `OverLimit`. | A client that took a 404 with `Authz-Revocation: pending` as not final, such as the work-around of the ERP demo, can send the request again on the 503 `revocation_pending` after `Retry-After` instead. A client that retries each 503 needs no change. None else. |
| 3.300.0 | 1.300.0 | 1.300.0 | postgres-adapter 6.38.0; the runtime library does not change: it stays at v0.218.0. It holds each change of 3.299.0 too. A connection URL with a `?` or a `#` that it does not encode in its user info (before the `@` that ends it, the first `@` before the first `/`), its password too, is refused with `invalid database configuration: the connection URL holds a character that it does not encode` before any DNS lookup. Before, such a URL was not refused: pgx ends the user info at the first `@` before the first `/`, so in a URL such as `postgres://db.example.com?password=se@cret.example` or `postgres://db.example.com?password=se@cret.example/db` it read `db.example.com?password=se` as the user info and `cret.example`, a part of the password, as the host name, and sent it to the resolver (check of PR #62; security review sec-65, L1). A URL with a `?` or a `#` in its password, such as `postgres://app:p?w@db.example.com/app`, was accepted before and is now refused: give it as `postgres://app:p%3Fw@db.example.com/app`. It also holds browser-backend 4.21.0, which only browser-service holds: the start of a local application with `STEGO_BROWSER_API_URL`, `STEGO_BROWSER_API_URLS` or `STEGO_BROWSER_API_CA_FILE` set, and a start whose client of an API cannot load its CA certificates (a `STEGO_BROWSER_API_CA_FILE` that it cannot read or that holds no PEM certificate), give the failure record the fault `browser.settings`, the variable and a fixed remedy. Before, they gave a plain error, and the record gave the stage alone (infra review of PR #25). | Encode each `?`, `#` and `@` of the user and the password of a `DATABASE_URL` (`%3F`, `%23`, `%40`), and give a password of the query after a path (`/` and the database name). For a browser-service, see the remedy of the refused variable in the failure record. |
| 3.301.0 | 1.301.0 | 1.301.0 | rest-api 4.49.0, postgres-adapter 6.39.0 and go-sdk 3.0.0; the runtime library does not change. It holds each change of 3.298.0 too (3.299.0 and 3.300.0 are the versions of PR #63 and PR #65). A ref field may set `searchable: true`: a list then searches it for equality, such as `search=vendor_id = '<id>'`, with a search index of the tenant and the field; a value that is not a UUID gets 400 (decision ST-SUP-Q242 (a)). A patch is a JSON merge patch: `null` clears an optional patchable field, which the OpenAPI document marks `nullable`, and `null` of a required field gets 422 that names it (decision ST-SUP-Q243 (a)). The `before_patch` and `after_patch` slots get a cleared field in `patch_fields` and `updated_fields` with the value `""`, and in the new member `cleared_fields`. The merge applies at the top level only: a `jsonb` member replaces the whole stored value. Before, `null` got 400 `Value is not nullable`. The Go client of a service gives each optional patch member the type `nullable.Nullable[T]` in place of `*T`. | A Go caller of a patch sets an optional member with `nullable.NewNullableWithValue(v)` (or `Set`) and clears it with `SetNull`. A ref that a release already has gets `searchable: true` only after ST-SUP-Q245 is decided: `stego compat` refuses its new index. A `before_patch` or `after_patch` fill that reads a field of `patch_fields` or `updated_fields` reads `cleared_fields` to tell a clear from an empty text. None else. |
| 3.302.0 | 1.302.0 | 1.302.0 | Runtime v0.219.0. It holds each change of 3.301.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.219.0 at h1:LqiGAdHiTKbvoDuGPXdGQWp8pU/fANGXdcUndHzlpbI=. The revocation status route `GET /authz/revocations/{id}` sends `Retry-After: 1` with its answer 200 `pending` when the request found no place of a waiter limit, so it did not wait; before, it sent no `Retry-After`. `tenant.Open`, `tenant.OpenOwner` and `tenant.Guard` refuse a connection string that does not parse with the error `tenant: the connection string does not parse`, which holds no part of the string and wraps no error; before, the error wrapped the `*pgconn.ParseConfigError` of pgx, whose field `ConnString` holds the password (security review sec-46c). The generated code does not change. | A client of the status route can wait for `Retry-After` before it asks again. A fill that read the pgx error of a `tenant.Config.DSN` that does not parse with `errors.As`: test for the text or for a non-nil error. None else. |
| 3.303.0 | 1.303.0 | 1.303.0 | Runtime v0.220.0, rest-api 4.50.0, postgres-adapter 6.40.0 and query 1.11.0. It holds each change of 3.301.0 and 3.302.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.220.0 at h1:ZDj6O07AhXWWWmCsh4XwRe0YFYHM28/MU5CRAeY5Hes=. A schema change of the new kind `index` builds the prefix index `(tenant_id, lower(field) text_pattern_ops)` of a public string field in the search of a listed entity, `CONCURRENTLY` at its expand step, on a table of `001_initial` or of an add step alike; the schema manifest names it by its definition (ST-SUP-RC01-OC55, docs/schema-changes.md, Index steps). A list search takes `field ^= 'text'` on each such field: the field matches when it starts with the text in any case, and a `%` or `_` of the text matches only itself (decision ST-SUP-Q244). `^=` on a field with no prefix index, on an enum, a ref or a field of another type, and an empty text, get 400. The OpenAPI document describes the condition in the `search` parameter. The schema check of the runtime takes the prefix index of a later index step in its exact form, so the release before starts after the step. Each generated query entity declares the type of each column, and the runtime takes a prefix condition only on a column of the type text. | To search a string field by its prefix, declare its index step, such as `{id: vendor-name-index, kind: index, entity: Vendor, field: name}` with `{change: vendor-name-index, phase: expand}`. `stego compat` refuses a new index step while the base runs a runtime library before v0.220.0: deploy this version with no index step first. An add step builds no prefix index, so the body of each applied migration stays as it was. A relax that takes a string field with a prefix index out of the search is refused. |
| 3.304.0 | 1.304.0 | 1.304.0 | browser-backend 4.22.0; the runtime library does not change: it stays at v0.220.0. It holds each change of 3.303.0 too. The API prefix of the browser backend lets the requests of one API wait for a revocation up to half of the permits of that API (at least one), also the requests that share a wait slot; before, the reads of one session for one revocation (at most 6 for each slot) took no place of the wait pool, so the waiting requests could hold every permit of an API, and the other users got 503 until the wait ended. The requests that share a slot also keep one waiting place for each other free place of the wait pool, so that the reads of one session cannot take the places that the slot of another session needs (security review of PR #72, L7). What a user sees: of six reads of one page after a write, with the API idle, 5 wait with `api_prefix` alone, 3 with one declared API, 2 with two or three declared APIs and 1 with four or more; before, all 6 waited. The other reads get the 503 `revocation_pending` at once, so a client that does not send a 503 again shows errors on such a page. A request past the limit, or past the 6 requests of a slot, gets no slot: the proxy reads the state of the revocation once and answers 503 with `Retry-After: 1`, `Authz-Revocation` and the code `revocation_pending` while it is pending (security review of PR #63, L5). The state read takes an answer only for the revocation that the request names. | None. Handle the 503 `revocation_pending` as for 3.299.0: send the request again after `Retry-After`. |
| 3.305.0 | 1.305.0 | 1.305.0 | postgres-adapter 6.41.0 and command 1.33.0; the runtime library does not change: it stays at v0.220.0. It holds each change of 3.304.0 too, and postgres-adapter 6.41.0 holds each change of 6.40.0. Generation no longer refuses a declared invariant of the kind `unique` or `sum_limit` (ST-STD-TXN-R17, decision ST-SUP-Q246): `unique` is a unique index of the tenant and its `by` fields, partial on its `where`, and `sum_limit` is a constraint trigger that locks the parent row and refuses a child row that takes the sum over the limit, with a second trigger on the parent table that refuses a limit lowered under the sum, each named by the invariant and in the schema manifest. A breach answers 409 `conflict` naming the `by` fields, or 400 `invalid` naming the summed field or the limit. An optional `by` field, a `sum_limit` with a `shared` or `system` parent, and an invariant named like a column of its table are refused. `no_overlap`, an invariant over an entity that a schema change changes and a service with no postgres-adapter stay refused. See [A declared invariant](commands-queries-workers.md#a-declared-invariant). | None: no service could generate with a declared invariant before. |
| 3.306.0 | 1.306.0 | 1.306.0 | tenancy 1.6.0; the runtime library does not change: it stays at v0.220.0. It holds each change of 3.305.0 too. The tenancy package of a pooled service holds the isolation suite `Isolation(ctx, db)` (ST-SUP-RC27-OC08): on a connection that logs in as the runtime role, and only there (another role, a superuser, a role with BYPASSRLS, or a role that is a member of a role with SUPERUSER or BYPASSRLS or of the owner role, which it could `SET ROLE` to, gets `ErrIsolationRole` before any table is read), it checks each owned table of `IsolationTables`: row-level security is enabled and forced and the generated policy is its only policy (permissive, for every command and role, with the generated USING and WITH CHECK), so a policy that is wrong for UPDATE or DELETE, or that opens the rows of an empty table, fails too; a read with the tenant setting of a new tenant, a read with no tenant setting and a read with an empty one see no row; and an insert of a row of another tenant is refused with insufficient_privilege. Each case runs in a transaction that it rolls back, with a transaction-local tenant setting, so no row that it writes and no tenant setting outlives the case; an insert that a broken policy admits may still advance a sequence and runs the BEFORE INSERT triggers of the table. A failure wraps `ErrIsolation` and names each table and why; a context that ends stops the suite with `ctx.Err()` alone. The read cases find a leak only in a table that holds rows; the catalog check does not need rows. Nothing calls it: a service runs it from its own test or check. | None. To use it, run `Isolation` against a database that holds rows of tenants, connected as the runtime role. |
| 3.307.0 | 1.307.0 | 1.307.0 | Runtime v0.221.0. It holds each change of 3.306.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.221.0 at h1:2VL3Rbf/nEz0OSzsBMQ45pvW55Nl9IhvhV/nUBF8g2s=. A wait for a revocation (`Authz-Revocation-After`, `Prefer: wait=N` on the status route `GET /authz/revocations/{id}`) answers the last read before its wait ends. Before, when the end of the wait and a read came at the same time, the request could answer from the result before that read: the status route answered 404 in place of `pending`, a read with `Authz-Revocation-After` answered with `Authz-Revocation: unknown`, or a wait answered `pending` in place of `complete`. The generated code does not change. | None. |
| 3.308.0 | 1.308.0 | 1.308.0 | Runtime v0.222.0 and jwt-auth 2.8.0. It holds each change of 3.307.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.222.0 at h1:QqUcmrPZkqoJ6P/HCdz8cZSLZzxr7QB6vinVGXMGrgQ=. A jwt-auth `public_key_file` now verifies a token whatever its `kid`: before, the service refused with 401 every token that named a `kid`, and Keycloak and most issuers always send one (security review sec-86 N5). The new optional jwt-auth setting `key_id` names the one `kid` that a token must have; a token of the key with another `kid` or with none gets 401 with `WWW-Authenticate: Bearer error="invalid_token", error_description="the key ID of the token is not the declared key ID"` and a problem detail that says so, which no other refusal and no token of another key gets. On the runtime data path `key_id` needs `public_key_file`; generation refuses it alone there, and refuses text of more than 255 bytes, with a control or invisible character (such as U+200B, U+FEFF or U+2028), with U+FFFD or with a space at an end, as the runtime does. The 401 is the same on the runtime data path and in the jwt-auth package of other services. The generated code of a service with no `key_id` does not change on the runtime data path; the jwt-auth package of other services gets the field `KeyID` of its `Config`, empty. | None. To pin the key ID of the key file, set `key_id` beside `public_key_file`. |
| 3.308.0 | 1.308.0 | 1.308.0 | grpc-application 2.6.0, grpc-processes 1.9.0, jwt-auth 2.7.0, oidc-auth 0.3.0 and rh-sso-auth 2.3.0 state `alternative_to`: the gRPC components name each other, and each auth provider names the other two (decision ST-SUP-Q247 (a)). Their emitted code does not change. A registry may hold two components whose output namespaces overlap only when each names the other in `alternative_to`; the load of every registry refuses any other overlap inside one registry, naming both components and both namespaces, as it refused an overlap across two registries before. `stego validate`, `plan` and `apply` refuse a service that composes two components of which one names the other, also when `component_namespaces` gives one of them another folder; before, a service could list grpc-application and grpc-processes with `component_namespaces`. | A service that lists both grpc-application and grpc-processes keeps one of them. A local registry whose components share a namespace gives one of them another namespace, or states each as the alternative of the other in `alternative_to` when a service never needs both. |
| 3.308.0 | 1.308.0 | 1.308.0 | grpc-application 2.7.0 removes the hooks of the 1.x registration factory from the emitted transport runtime (`out/grpcapi/transport/runtime.go`): `PrepareRegistrar`, `OnClose`, `SetCleanupObservations`, `ResourceVersion`, `SetResourceVersion`, `RetainedResourceRead` and `SetResourceState`. No emitted code called them (ST-SUP-RC07-OC18). The transport runtime of grpc-processes does not change. | None: hand-written code cannot call the transport runtime of grpc-application, because only fills run hand-written code. |
| 3.310.0 | 1.310.0 | 1.310.0 | Runtime v0.223.0. It holds each change of 3.308.0 too (3.309.0 and 1.309.0 are the versions of the first push of PR #95, with a runtime v0.223.0 that was never tagged). The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.223.0 at h1:lU+S2jFVvqwwN2bOB9mI/Du6IiRxO7nKJOUjp49gkYw=. A service start refuses a database whose migration ledger holds a migration of a later release that this release cannot accept: a ledger row that the release does not hold, whatever its name, passes only when the row has a `compatible_with` set and the release holds each migration that the set names, the rule of the ledger check of the migration job (ST-SUP-RC01-OC28, decision ST-SUP-Q252 (b)). The main case is a rollback: a release before a rename starts on the schema at expand, but no longer after the contract step of the later release. Before, such a start passed, and only the schema manifest check alerted when the contract step changed an object of the manifest. The refused start stops at the stage `service.start.migration` with `service.ErrMigrationLedger`, the fault `migration.later` and the cause `migration_later`; its log line names the migrations and no other value of the ledger. The protection holds only for a release that runs runtime v0.223.0 or later (archetypes 3.310.0 / 1.310.0 or later): a rollback to a release generated before 3.310.0 has no such start check. | None for a release that runs on its own database. After a rollback that this refuses, deploy the later release again, or a release after it. |
| 3.312.0 | 1.312.0 | 1.312.0 | Runtime v0.224.0 and rest-api 4.51.0. It holds each change of 3.310.0 too (3.311.0 and 1.311.0 are the versions of the first push of PR #100, with a runtime v0.224.0 that was never tagged). The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.224.0 at h1:o++bB4MSWoENySIdoZXqcwa6P8UupNW5z5baUc7W648=. A shorter start of the api: the service runtime loads the key set (a key URL, or the discovery document of the issuer and its key document) beside the steps of the database, and opens the audit pool, the pool of the charges and SpiceDB together after the schema check; a refused start gives the same stage and fault as before. The validation middleware of rest-api loads `validation.json`, a document with the paths, methods, parameters and checked request bodies of `openapi.json` and no responses, in place of `openapi.json`, and loads it in the background while the runtime starts; main waits for it before it listens, and a document that does not load stops the process before it listens, now after the runtime started; `stego apply` refuses such a document. Each start writes one line `service.start.stage` for each stage, with its duration, and one line `service.start.completed` with the time from the start of the process to the listener (see [Read the logs](operations.md#read-the-logs)). | Run `stego apply` and `stego deps`. None else. |
| 3.314.0 | 1.314.0 | 1.314.0 | Runtime v0.225.0. It holds each change of 3.312.0 too (3.313.0 and 1.313.0 are the versions of the first push of PR #102, with a runtime v0.225.0 that was never tagged). The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.225.0 at h1:GLSorvgj78s1xj87WIrtdYh4rbqRbTjHZXYTmD4dzTA=. A shorter schema check at the start of the api and in the migration job: it reads the catalog of all the tables, partitions and functions of the manifest in one statement inside its one read-only transaction, in place of about 17 statements for each table; the faults, their order and the faults that block do not change (decision ST-SUP-Q254). service.Migrate, Parts and WorkerParts do not change. | Run `stego apply` and `stego deps`. None else. |
| 3.315.0 | 1.315.0 | 1.315.0 | Runtime v0.226.0. It holds each change of 3.314.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.226.0 at h1:66a44VCzyC9ZjXNbttx3kcx99kMD4FipyYqiIISi114=. Only a test file of the runtime changes (security review sec-102, C1 and C2); the code that a service runs, service.Migrate, Parts and WorkerParts do not change. | Run `stego apply` and `stego deps`. None else. |
| 3.317.0 | 1.317.0 | 1.317.0 | Runtime v0.227.0 and command 1.34.0. It holds each change of 3.315.0 too (3.316.0 and 1.316.0 are the versions of the first push of PR #104, with a runtime v0.227.0 that was never tagged). The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.227.0 at h1:UrRjHadzZ6lqUzTbHM86ynGc9AtOxjdQ2AVGyrBmLGw=. A command can declare `reads: [Entity]` for an entity that it only reads: its fill gets `<Entity>Reader` with `Get` and `List` and values `<Entity>View` with no secret field, each row decided with the read or list permission of the entity as the caller (decision ST-SUP-Q257). A command with no `reads` generates the same code; service.Migrate, Parts and WorkerParts do not change. | Run `stego apply` and `stego deps`. To use it, move an entity that a command only reads from `writes` to `reads`, change its fill from `<Entity>Repository` to `<Entity>Reader` and `<Entity>` to `<Entity>View`, and sign the fill again. |
| 3.325.0 | 1.325.0 | 1.325.0 | Runtime v0.234.0. It holds each change of 3.317.0 too (3.318.0, 1.318.0, 3.323.0, 1.323.0, 3.324.0 and 1.324.0 are the versions of earlier pushes of PR #108). Runtime v0.228.0 and v0.231.0 were tagged from heads of PR #108 whose CI failed (a test import cycle, then an API check), and v0.234.0 replaces both: use v0.234.0. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.234.0 at h1:8hPl50tBgIfDjk3br3nZWZtGFrmBSEOAua2D3T9km1g=. A fix of the production outage of 2026-12-04: the release report of each process holds at most one connection of the pool of the runtime role. Before, a report that the database did not answer within 10 s was left, and the next report opened a new connection, so a stall of the database took one connection of each process every 10 s until the `CONNECTION LIMIT` of the role was used up and every call failed with SQLSTATE 53300. Now a report that passes its time limit sends the server a cancel request and keeps its connection until the server answers, or closes its socket when the server has not answered two intervals later, as on a half-open connection; a report that is due meanwhile is skipped and logged as `lease.release_report.failed`. So a stall leaves at most one backend of each process behind each 30 s. There is no server-side time limit: the cancel requests of the client and the lock timeout of 1 s of `release_beat` bound a report. A periodic job of the controller whose run failed runs again after 5 s, a wait that doubles with each failed run in a row, at most its interval, so the worker is ready again soon after the cause ends, not one interval later (decision ST-SUP-Q258). The SQL of the release reports, service.Migrate, Parts and WorkerParts do not change. | Run `stego apply` and `stego deps`. None else. |
| 3.326.0 | 1.326.0 | 1.326.0 | Runtime v0.235.0 and command 1.35.0. It holds each change of 3.325.0 too (3.319.0, 1.319.0, 3.321.0 and 1.321.0 are the versions of earlier pushes of PR #106, with a runtime v0.229.0 that was never tagged). The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.235.0 at h1:mjKnrcBHl+C1J6xrygt7wPh5cVfFleRYe65GOmXcq8o=. A command can declare `waits_for_own_writes: true`: before its decision it waits for the pending revocations of the caller's own earlier writes in its tenant, at most the wait cap (10 seconds) and half of the deadline, so it sees each row that the same caller created before the relay wrote its relationships (decision ST-SUP-Q256). A command that does not declare it generates the same code. The migration job adds the index `authz_revocations_pending` on `authz_revocations (tenant_id, principal, created_at DESC) WHERE completed_at IS NULL AND parked = 0 AND discarded = 0` once, in its new step `authorization_index` with `CREATE INDEX CONCURRENTLY`, which blocks no write; service.Migrate, Parts and WorkerParts do not change. | Run `stego apply` and `stego deps`, and let the migration job of the release run. To use it, add `waits_for_own_writes: true` to a command that must see the rows that its caller wrote in an earlier command. |
| 3.327.0 | 1.327.0 | 1.327.0 | Runtime v0.236.0, command 1.36.0 and worker 0.8.0. It holds each change of 3.326.0 too (3.320.0, 1.320.0, 3.322.0 and 1.322.0 are the versions of earlier pushes of PR #105, with a runtime v0.230.0 that was never tagged). The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.236.0 at h1:y1Eo7s/CI64jx1wuMXlnuAtZXMjkDleoC+ViaCtWdzs=. A command's `Get` of a row of a child entity, which has no resource type of its own, decides the read permission of the parent entity on the row that the child refers to, as the caller; before, it decided only the tenant (security review sec-104, I1). The service start and the migration Job refuse a database whose server encoding is not UTF8, such as SQL_ASCII, with an error that names the encoding; before, such a database started, and a prefix search (`^=`) answered 500 (erp-demo#133). The refusal of a ledger row with another digest names no digest (security review sec-95). | Run `stego apply` and `stego deps`. Check the encoding of each database (`SHOW server_encoding`); make a database that is not UTF8 again with `ENCODING 'UTF8'` before you deploy. Behaviour change: a fill of a command that reads a child row (no lock) for a caller who may not read each of its parents with a resource type now gets not found; a line under an order and a catalog item needs the read of both. `stego apply` refuses a command that writes or reads a child of an entity with no declared `permissions.read` (declare it, or `public`), or a child of a child (give it a reference to the entity with the resource type). |
| 3.328.0 | 1.328.0 | 1.328.0 | Runtime v0.237.0. It holds each change of 3.327.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.237.0 at h1:ISo9VmTgryKplJWFyALp076/6+JfMyofsfS0rgTmU8c=. Runtime v0.237.0 is v0.236.0 built with Go 1.26.12 and golang.org/x/net v0.64.0 (GO-2026-7052; go mod tidy also moves x/crypto, x/sync, x/sys and x/text); no package of the runtime changes. | Run `stego apply`, then `stego deps`. |
| 3.328.0 | 1.328.0 | 1.328.0 | jwt-auth 2.9.0 takes the optional setting `algorithms`, as oidc-auth has it (decision ST-SUP-Q259 (a), ST-SUP-RC11-OC34): the accepted signing algorithms, each once, from `RS256` and `ES256`; with no setting, or an empty list, it is `RS256` alone, as before. On the runtime data path the verifier accepts a token only when its `alg` is in the list and is the one algorithm of the key that its `kid` selects (an RSA key `RS256`, a P-256 key `ES256`), and refuses `none`, every HMAC algorithm and every other algorithm, such as `HS256` with the RSA public key as the secret. Generation refuses any other name, a name twice and a value that is not a list; with `public_key_file`, which holds one RSA key, the list must hold `RS256`. The jwt-auth package that a service off the runtime data path gets checks `RS256` alone, so generation refuses another list there. The generated code of a service that states no `algorithms`, or `RS256` alone, does not change; the runtime library does not change. | None. To accept ES256 tokens of a key set with P-256 keys (`STEGO_AUTHN_KEYS_URL` or `STEGO_AUTHN_KEYS_FILE`), set `algorithms: [RS256, ES256]` under `jwt-auth` in `service.yaml`. |
| 3.329.0 | 1.329.0 | 1.329.0 | Runtime v0.238.0 and rest-api 4.52.0. It holds each change of 3.328.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.238.0 at h1:HlZ/U2VvYev4K7hQHMqbzJd9iKuHvb/l2AM/6l8OCJ4=. A read or a list whose caller went away (the context of the request was cancelled, and the query failed only because of that cancel) answers 499 with the title Client Closed Request, not 500, and the runtime logs it as one DEBUG line `query.caller_gone`, not as a WARN line `query.authz.undecided` or an ERROR line `query.fill.failed`; the completion log of a 499 is INFO (decision ST-SUP-Q260). A deadline, a cancel while the caller still waits and every other failure keep 500 or 503. | Run `stego apply` and `stego deps`. None else. An alert or a dashboard that counts 5xx answers no longer counts the cancels of clients; count 499 to see them. |
| 3.330.0 | 1.330.0 | 1.330.0 | Runtime v0.239.0 and postgres-adapter 6.43.0. It holds each change of 3.329.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.239.0 at h1:ZnC2d5KJtv1cvO/oqAVA1zLFcCYqRw6YAb7O/SG2U5E=. The connectors of the tenant runtime moved from the package `tenant` to the package `pgconn`, which is now the one package of the runtime that imports the pgx driver (ST-STD-RUNTIME-R06): `tenant.Open`, `tenant.OpenOwner`, `tenant.Config`, `tenant.PoolBounds`, `tenant.Guard`, `tenant.Connection`, `tenant.CheckSession`, `tenant.ConnectFailure`, `tenant.StalePlan`, `tenant.ResetStatements` and `tenant.ErrRuntimeRole` are now `pgconn.Open`, `pgconn.OpenOwner` and so on, with the same behaviour and the same error texts. The old names stay in `tenant` as deprecated forwards, and `tenant.Config` and `tenant.PoolBounds` stay the types that `pgconn.Config` and `pgconn.PoolBounds` name, so code written for v0.238.0 still builds (ST-STD-RUNTIME-R03). `tenant.MigrationJob`, `tenant.Opened`, `tenant.Unavailable`, `tenant.Begin`, `tenant.Commit` and `tenant.ValidateForeignKey` stay. The generated `TenantConfig` gives a `pgconn.Config`. `tenant.Unavailable` reads no pgx error type: a SQLSTATE 55000 at connect counts through the error of the connector of `pgconn.Open`, as before, and no longer for a pool of `sql.Open` with the pgx driver. | Run `stego apply` and `stego deps`. A fill or a test that calls one of the moved names: import `github.com/910-software-solutions/stego/registry/runtime/pgconn` and use the name there. None else. |
| 3.330.0 | 1.330.0 | 1.330.0 | kubernetes-service 2.0.0 and namespace-allocation 0.1.0 (alpha). Namespace allocation is its own component (ST-SUP-RC26, ST-SUP-RC15-OC38). kubernetes-service no longer takes the settings `allocation_roles` and `allocation_profiles` or the worker setting `namespace_allocator`, and a service that does not declare namespace-allocation gets no admission policy, no allocation quota and no allocator. The allocator package moves from `out/deploy/allocation` to `out/allocation`. For a service that declares none of these settings, the rendered manifests do not change; the emitted renderer loses only the code of the allocation endpoints. | [Move namespace allocation to its component](#move-namespace-allocation-to-its-component) |
| 3.331.0 | 1.331.0 | 1.331.0 | Runtime v0.240.0. It holds each change of 3.330.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.240.0 at h1:oaZlO17SL1zu1OporJox3Pb/ZV+fmx6Wr/8n/WMtgpQ=. Runtime v0.240.0 is v0.239.0 with the tests of the transaction standard rules (ST-STD-TXN-R05 to R11, R14, R16 and R18) added to the module; no package of the runtime changes. | Run `stego apply` and `stego deps`. None else. |
| 3.332.0 | 1.332.0 | 1.332.0 | Runtime v0.241.0. It holds each change of 3.331.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.241.0 at h1:46HQouKtZLtcyihhasT/xkNechfGmA2khAOx8+HE4JU=. Runtime v0.241.0 keeps the v0.238.0 API of the package `tenant`: its connector names stay and call the package `pgconn/connector`, so a service that named them still builds, and apidiff against v0.238.0 passes. | None. |
| 3.333.0 | 1.333.0 | 1.333.0 | Runtime v0.242.0. It holds each change of 3.332.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.242.0 at h1:au/CFRgpQamecY2cMC/4aCm475608BKGcS3GYY6pE7A=. Runtime v0.242.0 is v0.241.0 with a test of the package `manifest` changed (the case-insensitive tenant red-team change runs on PostgreSQL 18); no package of the runtime changes. | None. |
| 3.334.0 | 1.334.0 | 1.334.0 | Runtime v0.243.0. It holds each change of 3.333.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.243.0 at h1:AGh67oxWcKTvkzdJInfNYVWPB4m/CPegG6aECzQ0XNM=. Runtime v0.243.0 is v0.242.0 with a test of the package `audit/auditoutbox` changed (ST-STD-TXN-R06-T03 compares the sink's events as a set); no package of the runtime changes. | None. |
| 3.335.0 | 1.335.0 | 1.335.0 | Runtime v0.244.0. It holds each change of 3.334.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.244.0 at h1:YjAptL5yjFZdbC68qzmcuWtJyUFse3H8il8I3sZsOR8=. Runtime v0.244.0 is v0.243.0 with a test of the package audit changed (the test roles get a per-run suffix and are dropped); no package of the runtime changes. | None. |
| 3.336.0 | 1.336.0 | 1.336.0 | Runtime v0.245.0. It holds each change of 3.335.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.245.0 at h1:eI1IxxvV2sPFXS3oNNNTqr32aGx84OgV9KV3lsLBkRs=. Runtime v0.245.0 is v0.244.0 with a change to the tests and the test helper internal/pgtest (the PostgreSQL tests also run as a role with CREATEDB and CREATEROLE that is not a superuser, and drop their roles and databases); no package of the runtime changes. | None. |
| 3.337.0 | 1.337.0 | 1.337.0 | Runtime v0.246.0. It holds each change of 3.336.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.246.0 at h1:G6hOxyIHJDmKvmFiHcGfA1MX2L3/gp9lLeiNVA9rLDc=. Runtime v0.246.0 is v0.245.0 with additions to the package `controller` only (apidiff: compatible): the code that the controller generator emitted the same for every declaration (`NamedCursorSource`, `SequenceCursorSources`, the state journal and state protection, `ErrNotReady`, `HealthHandler`), `MonitorListener`, `Recorder`, `Outcome` and `UseRecorder`, and `UseReconnectDrain`, which turns the drain of the reconnect delay (ST-SUP-RP02-LC10) on or off for the process; it is on by default, and the generated `Main` turns it off. controller 2.0.0 emits only `process.go` (`Main`, its probes and `Monitor`) and, with otel-tracing, `telemetry.go` (the recorder that `Main` passes to `UseRecorder`); keycloak-provider 0.20.0 and kubernetes-service 3.0.0 use `registry/runtime/controller`. Code that calls `registry/runtime/controller` without the generated `Main` records no controller telemetry; every shipped entry point (the kubernetes-service worker main) goes through `Main`. No other package of the runtime changes. | Do what the rows of this version below say. |
| 3.337.0 | 1.337.0 | 1.337.0 | controller 2.0.0, kubernetes-service 3.0.0 and keycloak-provider 0.20.0, with runtime v0.246.0. The controller code that is the same for every declaration is the runtime library's package `registry/runtime/controller` (ST-STD-RUNTIME-R05): `Run`, `RunKeyed`, `RunKeyedWatch`, `RunSweep`, `Scan`, `ScanFrom`, `ScanStream`, `ScanCycle`, `ScanCheckpointed`, `RunObservation`, `SequenceCursorSources`, `Metrics`, the state journal and every type and error that they take. The generated `out/controller` keeps only `Main` and `Monitor` (`process.go`) and, with otel-tracing, `telemetry.go`. A kubernetes-service worker function takes `*controller.Metrics` of `registry/runtime/controller`. The keycloak-provider lifecycle files import that package. The telemetry of a service that goes through the generated `Main` does not change: `Main` passes the recorder over the service's tracing package to `UseRecorder`. The keyed watches of such a service do not change either: `Main` calls `UseReconnectDrain(false)`, so no action runs between a failed watch session and the next, as before; code that runs a keyed watch without the generated `Main` gets the runtime's default, which runs the keys already queued during the reconnect delay (ST-SUP-RP02-LC10). Code that calls `registry/runtime/controller` without the generated `Main` records no controller telemetry; every shipped entry point (the worker main of kubernetes-service) goes through `Main`. | [Move a controller fill to the runtime library](#move-a-controller-fill-to-the-runtime-library) |
| 3.338.0 | 1.338.0 | 1.338.0 | The archetypes pin their Go SDK (ST-SUP-INV08): `go_sdk` names the official release go1.26.12 and the inventory of its contents (SHA-256 7ceeef3cea1adfd681f61c56ceaa64b854900fa941fc65c9f644c724258a73e2, 15066 files, 233167778 bytes). It holds each change of 3.337.0 too. `stego apply` records the pin in `.stego/state.yaml` under `archetype.go_sdk`, and `stego build` reads it from the source revision: it refuses an SDK whose contents differ, and names both digests (ST-BLD-INV05). The runtime pin does not change. | Run `stego apply` and commit `.stego/state.yaml`. `stego build` refuses a revision whose state records no Go SDK pin. A registry of your own: add `go_sdk` to each archetype, or the registry does not load. |
| 3.339.0 | 1.339.0 | 1.339.0 | Runtime v0.247.0. It holds each change of 3.338.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.247.0 at h1:6+WsnrM2VXpeJ/LEvwf5mAwM2K/laoTl9AYOFdZuAPc=. Runtime v0.247.0 is v0.246.0 with History and Change in the package audit, the entity history query of the audit-log component (ST-SUP-RC28-OC09): History reads the redacted changes of one resource of a tenant, oldest first. Only the package audit changes, and it only adds; the audit-log component emits `<Entity>History` over it. | Do what the rows of this version below say. |
| 3.339.0 | 1.339.0 | 1.339.0 | http-application 2.4.0 and grpc-application 2.8.0 state `hands_work_to`: the components that took over the work of their factory, each at 0.1.0 or later. http-application names command and query; grpc-application names command, query, worker and domain-probe (ST-SUP-INV21). Their emitted code does not change. A registry does not load a component version whose `hands_work_to` names a component that the registry does not hold at that version or later, and it does not load http-application 2.0.0 or later, grpc-application 2.0.0 or later or grpc-processes 2.0.0 or later when that version does not name its successors: command and query for http-application before 3.0.0, and command, query, worker and domain-probe for the others. The fault names the component version and each missing component. | A registry of your own that holds one of these components at such a version also holds command, query, worker and domain-probe, and names them in `hands_work_to` of that component. |
| 3.340.0 | 1.340.0 | 1.340.0 | Runtime v0.248.0. It holds each change of 3.339.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.248.0 at h1:by8Wg7AjQbP+qa2FHtiLJa9Xbxz/aeevf7mRqJWnMp4=. Runtime v0.248.0 is v0.247.0 with one new package, `pgconn/pgclient` (apidiff: compatible, additions only): the PostgreSQL client that postgres-client emitted the same for every declaration (`Options`, `ReadRow`, `ValidateDialAddress`, `Error`, `ErrNoRows`, the database lifecycle `DatabaseKey`, `DatabaseSpec`, `DatabaseIdentity`, `DatabaseNames`, `NewDatabasePassword`, `DatabaseServerIdentity`, `EnsureDatabase`, `DeleteDatabase`, `DatabaseCredentials`, `PrepareDatabaseCredentials`, `WithDatabaseOwner`, its errors and limits), and `OperationTracer`, which `Options.Trace` holds; `ReadRow` checks its scan destinations with a type switch, as the runtime imports no `reflect` (ST-STD-RUNTIME-R02). It is under the connector package `pgconn`, the one package that may import the pgx driver (ST-STD-RUNTIME-R06). postgres-client 2.0.0 imports it and emits only `telemetry.go`, with an otel-tracing peer. No other package of the runtime changes. | Do what the rows of this version below say. |
| 3.340.0 | 1.340.0 | 1.340.0 | postgres-client 2.0.0, with runtime v0.248.0. The PostgreSQL client is the runtime library's package `registry/runtime/pgconn/pgclient` (ST-STD-RUNTIME-R05), and the component emits no client code: with no otel-tracing peer it emits no file, and with a peer only `telemetry.go`, whose `Traced` gives an `Options` the operation tracer of the service's tracing package. The names and signatures of the client do not change, except that `Options` has the new field `Trace`; with no tracer the client emits no signal. `ReadRow` takes as a scan destination only a non-nil pointer to `bool`, an integer or floating-point type, `string`, `[]byte`, `time.Time` or `any`, or a `sql.Scanner` (the runtime library imports no `reflect`, ST-STD-RUNTIME-R02); it refuses any other destination, also a named pointer type such as `type P *int`, before the connection. A fill that imports the generated `out/postgres` does not compile until it is moved. | [Move a postgres-client fill to the runtime library](#move-a-postgres-client-fill-to-the-runtime-library) |
| 3.341.0 | 1.341.0 | 1.341.0 | Runtime v0.249.0. It holds each change of 3.340.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.249.0 at h1:AnjdV/scf4CI5uO/qXh0DjAon4RYIq3Ia2+zWcfqC9A=. Runtime v0.249.0 is v0.248.0 with the new package tracing, the telemetry runtime that otel-tracing emitted the same for every declaration (Runtime, NewRuntime and NewTracingRuntime with the declared service name, the signal helpers and their types, errors and limits), which otel-tracing 2.0.0 and its callers import (apidiff: compatible, additions only). The runtime imports no `reflect` there (ST-STD-RUNTIME-R02), and no other package of the runtime changes or imports it. | Do what the rows of this version below say. |
| 3.341.0 | 1.341.0 | 1.341.0 | otel-tracing 2.0.0, with the runtime library's new package `tracing`. The telemetry runtime that otel-tracing emitted the same for every declaration is the runtime library's package `registry/runtime/tracing` (ST-STD-RUNTIME-R05): `Runtime`, `NewRuntime`, `NewTracingRuntime`, the signal helpers `TraceClientHTTP`, `TraceClientRPC`, `TraceDatabase`, `TracePostgresOperation`, `TraceAuthKeyRefresh`, `TraceStartup`, `ObserveHTTP`, `RelayBrowserTelemetry`, `BrowserSettings` and `ExportEnvironment`, and their types, errors and limits. `NewRuntime` and `NewTracingRuntime` there take the declared service name as their first argument, the name that the telemetry gives when `OTEL_SERVICE_NAME` has no value, and refuse an invalid name. The generated `out/tracing` keeps only `runtime.go`: the constant `Service` and `NewTracingRuntime`, which the compiler wires into the process. The components whose emitted code used the generated package import the runtime package and give it the declared service name: browser-backend 4.23.0, cli-application 1.31.0, controller 2.1.0, go-sdk 3.1.0, grpc-processes 1.10.0, http-application 2.5.0, jwt-auth 2.10.0, postgres-adapter 6.44.0, postgres-client 2.1.0 and rh-sso-auth 2.4.0. The signals, their names and the local lines do not change. A fill that imports the generated `out/tracing` for anything but `NewTracingRuntime` does not compile until it is moved. | [Move an otel-tracing fill to the runtime library](#move-an-otel-tracing-fill-to-the-runtime-library) |
| 3.342.0 | 1.342.0 | 1.342.0 | Runtime v0.250.0. It holds each change of 3.341.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.250.0 at h1:mEJUB919pmLM80+CId1LxMj97koJHT08MIGaXuNgGCQ=. Runtime v0.250.0 is v0.249.0 with one new package, `keycloak` (apidiff: compatible, additions only): the realm-bound Keycloak provider that keycloak-provider emitted the same for every declaration (`Options` with `Platform`, `Transport` and `Response`, `New`, `Client`, `ClientBinding`, `ClientRepresentation`, `ClientIdentity`, `Secret`, the client, role, scope and mapper operations, the native, browser and service-account policies, their saved lifecycles on the controller runtime with `ClientNameCursorSource`, `VerifyServiceAccountToken`, `ManagedClientBinding`, its errors and limits). What varies with a service comes through `Platform`: its generated HTTPS client, the private-file read and the JWT verifier of its auth component. The runtime imports no `reflect` there (ST-STD-RUNTIME-R02). keycloak-provider 1.0.0 imports it and emits only `client.go` and the managed-client helpers. No other package of the runtime changes; `keycloak` imports the package `controller`, which does not change. | Do what the rows of this version below say. |
| 3.342.0 | 1.342.0 | 1.342.0 | keycloak-provider 1.0.0, with runtime v0.250.0. The Keycloak provider is the runtime library's package `registry/runtime/keycloak` (ST-STD-RUNTIME-R05). The component emits only `client.go`, with `Options` and `New`, which opens the provider of the runtime package over the service's generated HTTPS client and JWT verifier (its `Platform`), and, for declared `managed_clients` kinds, `managed_clients.go` with the `<Kind>ClientIdentity`, `<Kind>ClientBinding` and `<Kind>AudienceBinding` helpers. Every other name of the generated package (`Client`, `ClientBinding`, `ClientRepresentation`, the policies, the lifecycles, the errors and the limits) is now the runtime package's, with the same name and signature; the generated package keeps no alias of them. The lifecycles, `ClientIdentity` and `ClientNameCursorSource` are in the runtime package with or without `controller`. A managed-client id may not be `keycloak`. A fill that names a type, an error or a limit of the generated `out/keycloak` does not compile until it is moved. | [Move a keycloak-provider fill to the runtime library](#move-a-keycloak-provider-fill-to-the-runtime-library) |
| 3.343.0 | 1.343.0 | 1.343.0 | Runtime v0.251.0. It holds each change of 3.342.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.251.0 at h1:hONxQogYe5XBclzELwYMFF3w3Gkt6IeamPt4D8yerQI=. Runtime v0.251.0 is v0.250.0 with eight new packages (apidiff: compatible, additions only), the code that http-application, kubernetes-client, kubernetes-service, grpc-application, grpc-processes and cli-application emitted the same for every declaration (ST-STD-RUNTIME-R05): `httpclient`, `httptransport`, `kubernetes`, `deploy`, `grpc/transport`, `grpc/process`, `cli` and `buildidentity`. The runtime module now requires `github.com/coreos/go-oidc/v3` v3.21.0, `gopkg.in/yaml.v3` v3.0.1 and `golang.org/x/net` directly, and `github.com/go-jose/go-jose/v4` at v4.1.6 or later. No source of an existing package of the runtime changes. | Do what the rows of this version below say. |
| 3.343.0 | 1.343.0 | 1.343.0 | **Breaking.** http-application 2.6.0 and keycloak-provider 1.1.0. The endpoint transport and the HTTPS client are the runtime library's packages `registry/runtime/httptransport` and `registry/runtime/httpclient` (ST-STD-RUNTIME-R05). http-application emits only `bridge.go`, the response mappings and `body/body.go` with `JSONBody`, which maps a request object onto its type with reflection over `ReadJSONObject` of the runtime package, since the runtime library uses no reflection (ST-STD-RUNTIME-R01, R02): no `out/application/transport` and no `out/application/client`. A factory or fill that imports one of these packages does not compile until it imports the runtime package. The names and signatures do not change, except: `JSONBody` is `body.JSONBody` of `out/application/body`; the client does not trace by itself (give `Options.Trace` the `TraceClientHTTP` of `registry/runtime/tracing` to get the client signals that the generated client of a service with otel-tracing gave) and `Options` has the new fields `RefuseLinks`, `IdempotencyKey` and `Trace`. keycloak-provider changes only its emitted imports. browser-backend keeps its generated `out/browser/client` for now. http-application takes a minor version, not 3.0.0, because 3.0.0 is the version with no factory (ST-SUP-RC10-OC35, ST-SUP-INV21); this minor is breaking all the same. | [Move an http-application fill to the runtime library](#move-an-http-application-fill-to-the-runtime-library) |
| 3.343.0 | 1.343.0 | 1.343.0 | **Breaking.** kubernetes-client 2.0.0 and namespace-allocation 0.2.0. The bounded Kubernetes resource client is the runtime library's package `registry/runtime/kubernetes` (ST-STD-RUNTIME-R05), and kubernetes-client emits no code: `out/kubernetes` goes away. A fill that imports `out/kubernetes` does not compile until it imports the runtime package. The names and signatures do not change, except that `Options` has the new field `Trace`: the client reports its client signals only with it, such as `TraceClientHTTP` of `registry/runtime/tracing`. namespace-allocation 0.2.0 changes only its emitted import. | [Move a kubernetes-client fill to the runtime library](#move-a-kubernetes-client-fill-to-the-runtime-library) |
| 3.343.0 | 1.343.0 | 1.343.0 | kubernetes-service 4.0.0, with the runtime library's new package `deploy`. The renderer that kubernetes-service emitted the same for every declaration is the runtime library's package `registry/runtime/deploy` (ST-STD-RUNTIME-R05): `Render`, `Resources`, `RenderCommand`, `Options`, `EndpointBinding`, `Resource`, `KeyPrefix` and `ConfigurationAnnotation`. `Render`, `Resources` and `RenderCommand` there take a `Manifests` first: the manifest templates of the declared workloads, the names of the declared workers and RPC processes, and the render extensions of a component such as namespace-allocation. The generated `out/deploy/resources.go` keeps `Render`, `Resources`, `RenderCommand`, `Options`, `EndpointBinding`, `Resource` and `ConfigurationAnnotation` with the same signatures, as calls and aliases of the runtime package, and holds only what varies: it embeds the manifest templates of the declared workloads and names them. The rendered manifests, the command line of `out/deploy/render` and its errors do not change. Code in the generated package that called an unexported step of the renderer does not compile until it is moved; no emitted code does. | [Move a kubernetes-service fill to the runtime library](#move-a-kubernetes-service-fill-to-the-runtime-library) |
| 3.343.0 | 1.343.0 | 1.343.0 | **Breaking.** grpc-application 3.0.0 and grpc-processes 1.11.0, with the runtime library's new packages `grpc/transport` and `grpc/process`. The gRPC transport runtime that both components emitted the same for every declaration is the runtime library's package `registry/runtime/grpc/transport` (ST-STD-RUNTIME-R05): `New`, `Runtime`, `Options`, `Authenticate`, the limits, the registration hooks `PrepareRegistrar`, `OnClose`, `ResourceVersion`, `SetResourceVersion`, `RetainedResourceRead`, `SetResourceState` and `SetCleanupObservations`, the timestamp conversion `Timestamp`, `OptionalTimestamp` and `ErrTimestamp`, and the stream header check `RequireStreamHeaders`, `StreamHeader` and `ErrStreamContract`. The process boundary and its health monitor are its package `registry/runtime/grpc/process`. Neither component emits `out/grpcapi/transport` now, and grpc-processes emits no `client/stream_headers.go` and no `process/health.go`. A factory or fill that imports `out/grpcapi/transport`, or calls `RequireStreamHeaders` of `out/grpcapi/client`, does not compile until it imports the runtime package. The names and signatures do not change. `Application`, `Open`, `Identity`, `IdentityFromContext` and `Main` of `out/grpcapi/process` stay, so a factory that imports only that package needs no change. grpc-processes takes a minor version, not 2.0.0, because 2.0.0 is the version with no factory (ST-SUP-RC08-OC09, ST-SUP-INV21); this minor is breaking all the same. | [Move a grpc fill to the runtime library](#move-a-grpc-fill-to-the-runtime-library) |
| 3.343.0 | 1.343.0 | 1.343.0 | **Breaking.** cli-application 2.0.0, with the runtime library's new packages `cli` and `buildidentity`. The command runtime that cli-application emitted the same for every declaration is the runtime library's package `registry/runtime/cli` (ST-STD-RUNTIME-R05): `Application`, `Command`, `Field`, `PathParameter`, `ApplyResource`, `ApplyResult`, `Run`, `IdempotentWritesFrom` and the new `RunWith` and `Options`; the build identity is `registry/runtime/buildidentity` (`Record`, `Current`); and the CLI client is the HTTPS client `registry/runtime/httpclient` with the policy of the CLI (no CA file that is a symbolic link, the Idempotency-Key only on a POST and a PATCH). The component emits only `cmd/main.go` and, with no `factory_package`, `app/commands.go`: no `out/cli/command`, `out/cli/client` and `out/cli/buildidentity`. A factory or fill that imports `out/cli/command` does not compile until it imports `registry/runtime/cli`; the names and signatures do not change. `Run` reports no compiler build in the version command and traces no request: the generated main calls `RunWith` with both. | [Move a cli-application factory to the runtime library](#move-a-cli-application-factory-to-the-runtime-library) |
| 3.344.0 | 1.344.0 | 1.344.0 | Runtime v0.254.0. It holds each change of 3.343.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.254.0 at h1:26p/3UhbJwDQCDks/9s4JPrYRpHTsNXDdh3pxorj/Sw=. Runtime v0.254.0 is v0.251.0 with a test of the package controller changed (only the deadline case of TestScanStopsOnFailureAndCancellation sets a 1 ms page timeout); no package of the runtime changes. The versions v0.252.0 and v0.253.0 are not released: branches of work items pinned them with other content, and module caches hold them at those sums. | None. |
| 3.345.0 | 1.345.0 | 1.345.0 | Runtime v0.255.0. It holds each change of 3.344.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.255.0 at h1:5QYkuXun498sIBtRaqpsTDJ8JcGkCMxbVsP3S9RcoDk=. Runtime v0.255.0 is v0.254.0 with one new package, `jwtauth`, the JWT authentication that jwt-auth and rh-sso-auth emitted the same for every declaration (ST-STD-RUNTIME-R05), with `Options.Partner`, `ErrNotSent`, `ErrRedirect` and `MaxPartnerResponseBytes` added to `httpclient` for the partner client of https-destination, and with `HTTPSPlatform` added to `keycloak`, the platform that keycloak-provider emitted (apidiff: compatible, additions only). The runtime module now requires `github.com/golang-jwt/jwt/v5` v5.3.1 directly, the version that the generated code of jwt-auth required. No other package of the runtime changes, and neither the package `service` nor the migration Job imports `jwtauth`, `httpclient` or `keycloak`. v0.253.0 is not released: the branch of this change pinned it before the package controller test of v0.254.0. | Do what the rows of this version below say. |
| 3.345.0 | 1.345.0 | 1.345.0 | **Breaking.** jwt-auth 3.0.0, rh-sso-auth 3.0.0, http-application 2.7.0 and grpc-processes 1.12.0, with the runtime library's new package `jwtauth`. The JWT authentication that jwt-auth and rh-sso-auth emitted the same for every declaration is the runtime library's package `registry/runtime/jwtauth` (ST-STD-RUNTIME-R05): `Identity`, `IdentityFromContext`, `Config`, `NewVerifier`, `Verifier`, `ErrKeyID`, `Grant`, `GrantPolicy`, `NewGrantPolicy`, `ParseGrantPolicy`, `VerifyWithJWKS`, `JWKSConfig`, `JWKSVerifier`, `NewJWKSVerifier`, the SSO handler `JWTHandler` and the SSO claim mapping `Payload`, `GetAuthPayload`, `GetAuthPayloadFromContext`, `TokenFromContext`, `GetUsernameFromContext` and `SetUsernameContext`. jwt-auth emits only `middleware.go` with `NewAuthMiddleware` and `NewVerifierFromEnvironment`, and rh-sso-auth adds only `sso.go` with `NewJWTHandler`, `NewJWTHandlerWithContext` and, with otel-tracing, `NewJWTHandlerWithTelemetry`; these keep their names and now return the runtime package's types. Every default and every refusal of the verifier, the key set, the key source, the middleware and the SSO handler stays: RS256 only, the 2048 to 8192 bit key, the issuer, audience, subject, issue time and expiry with no clock skew, the access-token rule, the 401 problem document, the declared values that the variables cannot override, `AUTH_ENABLED`. What the declaration states (issuer, audience, key file, role claim, key ID, header, problem type and code, key source, public paths) is now a field of `jwtauth.Declaration` or `jwtauth.SSOConfig` in the emitted file; `Config` has the new fields `Header`, `ErrorType` and `ErrorCode`, and `JWKSConfig` the new field `Trace`: a key source reports its key refresh signals only with it. A fill that names a type or a function of `internal/auth` other than these constructors does not compile until it imports the runtime package. http-application 2.7.0 gives the factory `*jwtauth.Verifier`, so `New` of an http-application factory changes its parameter type; it takes a minor version, not 3.0.0, because 3.0.0 is the version with no factory (ST-SUP-RC10-OC35, ST-SUP-INV21, ST-SUP-Q298); this minor is breaking all the same. grpc-processes 1.12.0 changes only its emitted imports: `Identity` and `IdentityFromContext` of the process package keep their names and fields. keycloak-provider: see the row of 2.0.0. | [Move a jwt-auth or rh-sso-auth fill to the runtime library](#move-a-jwt-auth-or-rh-sso-auth-fill-to-the-runtime-library) |
| 3.345.0 | 1.345.0 | 1.345.0 | **Breaking** for https-destination only. go-sdk 3.2.0 and https-destination 0.2.0 (alpha). The bounded HTTPS client that both emitted the same for every declaration is the runtime library's package `registry/runtime/httpclient` (ST-STD-RUNTIME-R05), which has the new `Options.Partner` with `ErrNotSent`, `ErrRedirect` and `MaxPartnerResponseBytes` for the partner client (apidiff: compatible, additions only). go-sdk emits no `internal/transport`; its `client.go` opens the runtime client with the policy of the SDK (the caller's `Idempotency-Key` only on a POST and a PATCH, a CA file that may be a symbolic link, and with otel-tracing the client signals), and the public API of the SDK does not change. https-destination emits no `client.go`: `New`, `Options`, `Client`, `Response`, `ErrNotSent`, `ErrRedirect` and `MaxPartnerResponseBytes` of the generated partners package are the runtime package's, and the answer rules of a partner do not change. | [Move an https-destination fill to the runtime library](#move-an-https-destination-fill-to-the-runtime-library) |
| 3.345.0 | 1.345.0 | 1.345.0 | **Breaking.** keycloak-provider 2.0.0. The platform that the emitted `client.go` gave the provider is the runtime library's `keycloak.HTTPSPlatform` (ST-STD-RUNTIME-R05): the HTTPS client of `registry/runtime/httpclient` to the Keycloak server (verified TLS to the CA of `CAFile`, no redirect, no `Idempotency-Key`), the private credential file read through a symbolic link too, `VerifyWithJWKS` of `registry/runtime/jwtauth` for a service-account token, and `Trace` for the client signals. The component emits no `client.go`: `Options` and `New` of `out/keycloak` go away, and with no `managed_clients` kind it emits no file. A fill that calls `New` of `out/keycloak` does not compile until it calls `keycloak.New` of the runtime package. Every default and refusal of the platform stays. | [Move a keycloak-provider fill to keycloak.HTTPSPlatform](#move-a-keycloak-provider-fill-to-keycloakhttpsplatform) |
| 3.348.0 | 1.348.0 | 1.348.0 | Runtime v0.258.0. It holds each change of 3.345.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.258.0 at h1:80I7oiX/2WW9d03d/AfqlTR+f60lTm4liF75QscUcAY=. Runtime v0.258.0 is v0.255.0 with two new packages, `pgconn/pgadapter` and `health`, the database opener of postgres-adapter and the monitor of health-check, and one new file each in `tenant` (`Isolation`, `IsolationConfig`, `IsolationReport`, `ErrIsolation`, `ErrIsolationRole`) and `outbox` (`MigrationAfterFormer`), the code that postgres-adapter, health-check, tenancy and outbox emitted the same for every declaration (ST-STD-RUNTIME-R05; apidiff: compatible, additions only). No existing source file of the runtime changes, and the package `service` does not change; `pgadapter` imports `pgconn`, which does not change. The versions v0.256.0 and v0.257.0 are not released: earlier heads of the branch of this change pinned them. | Do what the rows of this version below say. |
| 3.348.0 | 1.348.0 | 1.348.0 | **Breaking.** postgres-adapter 7.0.0, tenancy 2.0.0, health-check 2.0.0, idempotency 0.5.0 (alpha) and outbox 2.2.0, with the runtime library's new packages `pgconn/pgadapter` and `health`, `Isolation` added to `tenant` and `MigrationAfterFormer` added to `outbox`. The code that these components emitted the same for every declaration is the runtime library's (ST-STD-RUNTIME-R05). postgres-adapter: the database opener is `pgadapter.Open` with `Options` (its `Trace` is the database signal of a service with otel-tracing), `Configuration`, `TenantConfig`, `ReadPoolSettings`, `LoopbackTestMode`, `ErrForeignTables`, `ForeignLedger` and `CheckTables`; `database.go` emits only `OpenDatabase` and `runtime_access.go` only `TenantConfig` and `CheckLedger`, with the same signatures; `ErrForeignTables` of the storage package goes away. tenancy: the isolation suite is `tenant.Isolation` with `IsolationConfig`, `IsolationReport`, `ErrIsolation` and `ErrIsolationRole`, and `isolation.go` emits only `IsolationTables`, `IsolationTenantColumn` and `Isolation`, which now returns `tenant.IsolationReport`; `ErrIsolation`, `ErrIsolationRole` and `IsolationReport` of the tenancy package go away. health-check: the monitor is `health.Monitor` with `NewMonitor`, `NewDatabaseMonitor`, `Check` and the limits, and `health.go` emits only the constructor that the wiring calls (`NewMonitor(parent)`, or `NewDatabaseMonitor(parent, db)` with the setting `database`), which returns `*health.Monitor`; with a browser application it emits no `health.go`. idempotency: no `schema.go` (`SchemaSQL` goes away: the key table is `idempotency.Migration` of the runtime, which the migration job applies), no `purge.go` (`PurgeInterval` and `NewPurgeJob` are in `settings.go`), and `fingerprint.go` only when an operation takes the key. outbox: `Migration` of the emitted package calls `outbox.MigrationAfterFormer`; its text does not change. Every default and every refusal stays: the verified TLS, loopback and pool rules and the connect errors of the opener, the ledger check, the role, catalog, read and insert checks of the isolation suite, the bounds of the monitor, the nil-database refusal of the purge job and the former-table step. | [Move a postgres-adapter, tenancy, health-check or idempotency caller to the runtime library](#move-a-postgres-adapter-tenancy-health-check-or-idempotency-caller-to-the-runtime-library) |
| 3.349.0 | 1.349.0 | 1.349.0 | Runtime v0.259.0. It holds each change of 3.348.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.259.0 at h1:LVJucjQqkJu2mUL5tMrYSfaI7Je+vyuj8/L6AJE6gPI=. Runtime v0.259.0 is v0.258.0 with a change of the package lease (a backfill batch reads the lease row with no lock before its step and locks it with Fence only from the end of its step to its commit, also when it writes no checkpoint, so a renew of the holder no longer waits for a batch that waits on a row lock or runs a long statement and lose its own lease). Only the source of `lease` changes (`backfill.go` and `lease.go`; apidiff: no change of the exported API). No other package of the runtime changes, and `service.Migrate` reads the same fields of `Parts`. | None. |
| 3.350.0 | 1.350.0 | 1.350.0 | Runtime v0.260.0. It holds each change of 3.349.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.260.0 at h1:RD2MBNDsHO5qI/3vbhMaLCZPA16SVEwOZ7+nkt3/e84=. Runtime v0.260.0 is v0.259.0 with a fix of the package lease: before its step, a backfill batch reads the lease row with no lock and checks it against the holder's token. A renew of the holder could commit between that read and the check, and the batch then stopped the holder as if another holder had the lease, so the migration job held the lease again and reported a stall later than three lease durations. The check now accepts each token of the holder from its token before the read up to its token after it, or the next token while a renew runs; another holder, a lower token and a higher token still stop the holder, and the locked check before each commit does not change. Only the source of `lease` changes (`lease.go`, and the test `backfill_test.go`; apidiff: no change of the exported API). No other package of the runtime changes, and `service.Migrate` reads the same fields of `Parts`. | None. |
| 3.351.0 | 1.351.0 | 1.351.0 | Runtime v0.261.0. It holds each change of 3.350.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.261.0 at h1:AUhIq6UdbBM6dubRjwNegqL5wvijoQN+owL35Bx0cOE=. Runtime v0.261.0 is v0.260.0 with tests of the package audit changed (the cost tests of ST-SUP-RP05-LC04-T07 and T08 measure CPU as the least of equal-repeat runs per size in alternating order, run first, and compare a chain of sizes from the bottom up); no package of the runtime changes. | None. |
| 3.352.0 | 1.352.0 | 1.352.0 | Runtime v0.262.0. It holds each change of 3.351.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.262.0 at h1:nwzazYgYonzBUIz9FSFkNcI7tWo8dsOgXCFxOVDUmzM=. Runtime v0.262.0 is v0.261.0 with a fix of the package httpclient: Do refuses an answer whose declared length is above MaxResponseBytes before it reads the body, and keeps the class of an answer it read (a success, a refused response, a redirect) when the time limit ends after the read, so a body above the limit is a response failure, not a deadline. Only the source of httpclient changes (client.go, and completion_test.go; no change of the exported API). browser-backend 4.24.0 emits the client of an API with the same fix. | None. |
| 3.352.0 | 1.352.0 | 1.352.0 | `stego test` tries the `go list` that completes the module files of the fills again when it fails only on a network fault of proxy.golang.org or sum.golang.org (an HTTP/2 stream error, a connection reset, a timeout or an HTTP 5xx): at most four tries, with a wait of 2, 4 and 6 seconds. Before each try it puts back the staged `go.mod` and `go.sum`, and it writes one line to standard error, such as `stego: go list hit a network fault (stream error); trying again (2 of 4)`. A checksum mismatch (`SECURITY ERROR`), a 404, a 410 and every other error, such as an error in your own code, fail at once as before. The module sources do not change: `GOSUMDB` stays on, and each try checks each module again. | None. |
| 3.353.0 | 1.353.0 | 1.353.0 | Runtime v0.263.0. It holds each change of 3.352.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.263.0 at h1:qvAl7JQtNx7g17hC5QGYXNXM+nJ91SjZ0XyHH9XPtS8=. Runtime v0.263.0 is v0.262.0 with the code-point order of text (ST-SUP-Q305): the packages query (`query.Spec` gets `CodePoint` and `Collated`; a list of such an entity compares, orders and pages its text in the C collation; an entity with neither keeps its statements), command and query (a statement that ends with SQLSTATE 57014 while the caller waits answers 503 `unavailable` with `Retry-After`, not 500), and manifest (`manifest.Index.Collations`: the schema check refuses an index key in another collation than the C collation that the manifest names). It also holds rest-api 4.53.0 and query 1.12.0, whose generated query entities name the code-point order, and the C search indexes of postgres-adapter with their rebuild by the migration job. | See the row of this version marked **Security fix**, and [Take the code-point order of text](#take-the-code-point-order-of-text). |
| 3.353.0 | 1.353.0 | 1.353.0 | **Security fix: take it on each deployed service** (denial of service through long text on a database of a glibc locale). postgres-adapter, query and the runtime library (runtime v0.263.0). A list compares text in the code-point order, the C collation, in its `search`, its `orderBy` and the position of its cursor; before, it compared text in the collation of the database. On a database of a glibc locale, such as `en_US.utf8`, one compare of two long texts of four-byte characters takes seconds of CPU, so a client could make a search or an ordered page of a field of long text run past the statement timeout of a query, 5 s, and answer 500 (ST-SUP-Q305). The search indexes are in the C collation. The migration job of the new release builds each search index of the database again in the C collation, `CONCURRENTLY`, and puts it in place of the old one in a short transaction; a job that stops part way comes to the same indexes on its next run. A statement that runs past its statement timeout (SQLSTATE 57014) answers 503 with `Retry-After` and the code `unavailable`, and `Unavailable` over gRPC, in a query and in a command, not 500 `internal` (ST-SUP-RP10-LC43). The unique indexes of text keys stayed in the collation of the database in this release; 3.355.0 puts them in the C collation (security fix). | [Take the code-point order of text](#take-the-code-point-order-of-text) |
| 3.354.0 | 1.354.0 | 1.354.0 | Runtime v0.263.1. It holds each change of 3.353.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.263.1 at h1:4+DtsP78xlr9c9jocHHNNgQdDjwt6876iNG9T7ZFRIE=. Runtime v0.263.1 is v0.263.0 with a change to the tests of the package pgconn and the test helper internal/pgtest (the TLS test of pgconn turns TLS on in a PostgreSQL container of its own, pgtest.OwnDSN, never in the shared server); no package of the runtime changes. | None. |
| 3.355.0 | 1.355.0 | 1.355.0 | Runtime v0.263.2. It holds each change of 3.354.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.263.2 at h1:gFO3EOfM4gulRFe/FDh/Xs9d6Q1qQOKGuLZ+TUDFg54=. Runtime v0.263.2 is v0.263.1 with a fix of the package service (workers.go): in the worker mode the pool of the worker role keeps idle as many connections as it may open, at least its claim slots and 2. Before, it kept at most 4 idle, the default of `STEGO_DATABASE_MAX_IDLE_CONNECTIONS`, so each poll cycle closed connections and opened new ones, and under load the claims ran past the statement timeout of the queue, 5 s, and counted as database failures. When `STEGO_DATABASE_MAX_IDLE_CONNECTIONS` is set in the environment of the worker process, with any value, also 4, the pool of the worker role keeps at most that number idle, as before; only an unset variable gives the new bound. It also changes a test of the package audit (TestEvent RP05-LC05-T04 bounds the CPU time of its thread and its allocations, not the wall clock; event_test.go). Only the source of the package service changes (no change of the exported API). | A worker Deployment that sets `STEGO_DATABASE_MAX_IDLE_CONNECTIONS` only to stop the reconnects can remove it. To keep the old idle bound of the worker pool, set `STEGO_DATABASE_MAX_IDLE_CONNECTIONS: "4"` for the worker Deployment. Each worker replica can now hold up to its open bound of idle backends, up from 4. With `STEGO_DATABASE_MAX_OPEN_CONNECTIONS` unset, the open bound is 16, or the claim slots + 2 when that is more, so a worker replica can hold up to 16 idle backends; slots+2 applies only past 14 claim slots. Size `max_connections` of the database for that open bound on each worker replica. |
| 3.355.0 | 1.355.0 | 1.355.0 | **Security fix: take it on each deployed service** (denial of service through long text on a database of a glibc locale). postgres-adapter and command. The unique indexes of text keys compare text in the code-point order, the C collation: the index of a unique field, of a `unique_composite` group, of an `upsert_key` with its scope and implicit fields, of the key of a `within` reference and of a declared invariant of kind `unique`, on the tenant column and each key of the type `text` or `character varying`. Before, they were in the collation of the database: on a database of a glibc locale, such as `en_US.utf8`, an insert or an upsert of a new value of 500 four-byte characters with a tenant of 255 bytes took 13 to 47 s of CPU at 0.4 CPU against 16 rows, so any client could stall the writes of a table; in the C collation it takes under 1 ms. A unique index refuses the same duplicates with the same constraint and problem code (ST-SUP-RC01-OC57). The migration job builds each such index again in the C collation `CONCURRENTLY` and puts it in place in a short transaction, as for the search indexes of 3.353.0, and moves the foreign key of a `within` reference onto the new index: added `NOT VALID` in that transaction, then validated by the same job. The upsert lookup and the declared lists of commands and workers compare the tenant and each text term in the C collation. An upgrade from 3.353.0 is supported, as from a release before it: the ledger takes the digests of `001_initial` and of each step body in the form that 3.353.0 wrote, with the search indexes in the C collation and the unique indexes in the default collation, and the job rebuilds the unique indexes. | [Take the code-point order of text](#take-the-code-point-order-of-text) |
| 3.356.0 | 1.356.0 | 1.356.0 | Runtime v0.263.3. It holds each change of 3.355.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.263.3 at h1:qPQMOrq8T8k0zpeni6BZYGmfNL4EBuTICHSnvSAjB7E=. Only tests and their internal helper change. The tests of authn, tenant, ledger and money read compiler export data for imports. The allocation test reuses integers for its exact calculations. The worker test sets the response before it releases each retry. The lease test tracks each new statement after a database stall. The PIN test starts all 12 requests with open sessions. The migration test checks that the second holder took the lease and committed the transfer. The revocation tests check the pool between status reads and start the stale read window before the relay writes. The ticker test waits for the write and checks the deadlines of both tenants. The runtime API and behavior stay the same. | None. |
| 3.357.0 | 1.357.0 | 1.357.0 | Runtime v0.264.0. It holds each change of 3.356.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.264.0 at h1:VxYnmHOosjLrZp6nX8DnpYVs3GBHReZ4eBeWvyJWT1U=. Only the package authn changes. The token verifier accepts a token whose header has no `typ`, as Dex sends it (RFC 7519, section 5.1, makes `typ` optional). Before, a service behind Dex answered 401 to every sign-in. A `typ` that is in the header must still be `JWT`, `at+jwt` or `application/at+jwt`, in exactly that case, and each other check of the token stays: the algorithm, the key, the signature, the refused header members, the issuer, the audience, the subject, the times, the ID token markers and the refusal of a logout token. When the verifier refuses a token of an HTTP request, the service writes the WARN line `authn.token.refused` with the fixed reason in `stego.reason`, at most one line for each reason in one minute, with the count of the refusals that wrote no line in `stego.held_back`. The line holds no token, claim or key ID, and the 401 answer does not change. The verifier of the package jwtauth, which jwt-auth and rh-sso-auth use off the runtime data path, does not change: it still refuses a token with no `typ`. | For Dex, sign in with oidc-auth, set `accept_id_token: true` and make the `audience` the Dex client ID, because Dex marks its access token as an ID token too. See [Accept an ID token as the bearer](operations.md#accept-an-id-token-as-the-bearer-oidc-auth). If your provider puts a `typ` in its access tokens only, its other tokens, with no `typ`, are no longer refused for that: make sure that none of them has the `audience` of the service in its `aud`. An alert that counts WARN lines can count the new line too. To read the reasons, see [Find why a token gets 401](operations.md#find-why-a-token-gets-401). |
| 3.358.0 | 1.358.0 | 1.358.0 | Runtime v0.264.1 and command 1.37.0. It holds each change of 3.357.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.264.1 at h1:h9SCRH6a73+gi9WnyjlXT/UyeflfuYv2jz0AWOcvSyY=. `stego validate`, `plan` and `apply` accept a child entity, which has no resource type of its own and refers to an entity with one, under SpiceDB authorization (decision ST-DECL-Q57). Before, each such declaration was refused, because the check asked for a relation of a resource type that the child does not have. A child names in `references` the permission of its parent alone, with no relation, and at least one such reference is required. Only a command writes or reads a child, and the runtime decides each of its rows on the parent row; a worker, a query or a collection over a child is refused, with the rule `child-entity` or the rule that covers it. Runtime v0.264.1 changes the source of the package command only: a locked read (`GetForUpdate`, `GetForDelete`) of a child row that moved to another parent before its lock is a conflict, as a write of that row is; before, it gave the row with a decision on the old parent alone. command 1.37.0: the list of a child entity takes `Loaded<Parent>View` when the command only reads the parent; before, the generated service did not compile. The generated code of a service with no such list does not change; service.Migrate, Parts and WorkerParts do not change. | Run `stego apply` and `stego deps`. None else. To use it, see [Declare a child entity](commands-queries-workers.md#declare-a-child-entity). |
| 3.359.0 | 1.359.0 | 1.359.0 | Runtime v0.265.0 and rest-api 4.54.0. It holds each change of 3.358.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.265.0 at h1:vnnOf72EN8SgBWmL4QZvXUFzwQngjkkHcUzeUZhdt4w=. An upsert that a caller sends again at once answers 200 with the row (decision ST-SUP-Q307 (a)). Before, it answered 409 until the relay wrote the relationships of the row that the first upsert made, because SpiceDB lets nobody see the row before that. rest-api 4.54.0: when the insert of an upsert meets a unique key, the upsert waits for the caller's own pending writes, within the wait cap, the write age and the waiter limits of `waits_for_own_writes`, and runs once more. The second run decides in SpiceDB as the first one does, so a key that a row of another user holds, which the caller may not see, still answers 409. An upsert that meets no unique key does not wait. Runtime v0.265.0 changes the source of the package command only, with one new function, `AwaitOwnWritesAfterConflict`, which the generated upsert calls. The generated code of a service with no upsert changes only in the detail text of the 503 `revocation_pending`; service.Migrate, Parts and WorkerParts do not change. | Run `stego apply` and `stego deps`. Two answers of an upsert can be new to its clients. A 409 for a key that another user's row holds comes up to the wait cap (10 seconds) later when the caller has a write that is still pending. Over a waiter limit with such a write, the upsert answers 503 `revocation_pending` with `Retry-After: 1`: send it again. The before slots of the upsert run again in its second run, so a before slot that acts outside the database must accept a second call, as it must when a command runs again after a conflict. See [Send an upsert again](commands-queries-workers.md#send-an-upsert-again). |
| 3.360.0 | 1.360.0 | 1.360.0 | Runtime v0.266.0. It holds each change of 3.359.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.266.0 at h1:MegaG5ywU246rOTF3UvjcCL2czvzTyqrfHEsjgrm0HY=. Under load, new rows become readable sooner. The authz relay lands the relationship writes that wait in one request to SpiceDB, under one hold of the floor lock (decision ST-SUP-Q306); before, each write was a request of its own. It also runs up to eight claim slots, within the connections that the worker pool already has. In a test with simulated network times, 257 writes a second landed with eight slots, against 32 with one slot before; a worker that keeps only one or two slots landed 6% to 12% fewer than before. A revocation is in force as before: the floor moves only to the token of a request that holds the write, and when SpiceDB refuses a request, each write goes again alone, so only the refused one parks. Runtime v0.266.0 changes the source of the packages authz, outbox and service: new are `Destination.Slots`, `Worker.Reserve` and `Worker.Slots` of outbox, and `RelaySlots`, `RoundBound` and `RoundCeiling` of authz. The worker pool is now sized after the relay registers, so a worker with many destinations and a small `STEGO_DATABASE_MAX_OPEN_CONNECTIONS` starts; before, the outbox worker could refuse the pool. The generated code does not change; service.Migrate, Parts and WorkerParts do not change. | Run `stego apply` and `stego deps`. There is no schema step, and the old and the new version can run side by side in a rolling release or a rollback. The worker pool opens no more connections than its limit, as before, but under load it uses more of them: up to 13 for a service with three destinations and no Kafka inbox, about 6 before. Check that the database server has room for them. A worker Deployment that sets `STEGO_DATABASE_MAX_OPEN_CONNECTIONS` below 13 gets fewer extra slots, and at 6 or less none; no log line says so. For the speed, set it to 13 after you size the server, see [Size the PostgreSQL server](delivery.md#size-the-postgresql-server). If you run SpiceDB with `--write-relationships-max-updates-per-call` below 9, raise it: SpiceDB refuses a larger request, and each write then goes alone. |
| 3.361.0 | 1.361.0 | 1.361.0 | Runtime v0.266.1. It holds each change of 3.360.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.266.1 at h1:R0N2O9fqywgIp6UIL0YE580Qb2/ZzbiH3kcsa4fJJ/g=. Only the package authn changes. When the verifier refuses the token of a gRPC call, the service writes the WARN line `authn.token.refused` with the fixed reason in `stego.reason`, as it does for an HTTP request. Before, only the 401 of an HTTP request had the line. The limit holds for both together: at most one line for each reason in one minute, with the count of the refusals that wrote no line in `stego.held_back`. The line holds no token, claim, key ID, method or argument, and it does not tell if the token came over HTTP or gRPC. The caller gets `UNAUTHENTICATED` with the same text as before. The generated code does not change; service.Migrate, Parts and WorkerParts do not change. | Run `stego apply` and `stego deps`. There is no schema step, and the old and the new version can run side by side in a rolling release or a rollback. An alert on `authn.token.refused` now counts gRPC calls too. To read the reasons, see [Find why a token gets 401](operations.md#find-why-a-token-gets-401). To sign in with Dex, see [Set up Dex](operations.md#set-up-dex-oidc-auth), which also says which claims of Dex are safe as the tenant: do not use `email`, a name or `iss`. |
| 3.362.0 | 1.362.0 | 1.362.0 | Runtime v0.267.0. It holds each change of 3.361.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.267.0 at h1:e+3+NBLwTxyE0Ib2l6PuMou1nPHpoJ55FMtxdm6TjZM=. Only the package command changes. `GetForUpdate` and `GetForDelete` of a child entity (an entity with no resource type, decided on its parent) now decide the permission of the reference on each parent that the fill gives before they read the row. A row under another parent than the one given answers 404, as an ID that does not exist does; before, it answered 500. While SpiceDB does not answer, each of these reads answers 503, whether the row exists or not. A locked read of a child with no parent, or with a parent that no reference of the child names, is an internal error for each ID; before, an ID that does not exist gave 404. A locked read of a row that does not exist, or that is under another parent, costs one more check at SpiceDB. A child with two references to the same entity, each with a permission of its own, takes 4 checks in place of 2 for each locked read. `stego validate` and `stego plan` refuse a command that writes a child entity and does not name in `writes` or `reads` the entity of each required reference of the child to an entity with a resource type (ST-DECL-INV38). The generated code does not change; service.Migrate, Parts and WorkerParts are those of v0.266.1. | Run `stego validate`, then `stego apply` and `stego deps`. There is no schema step, and the old and the new version can run side by side in a rolling release or a rollback. When `stego validate` refuses a command, add the parent that it names to the `reads` of the command. When the command only reads the child, move the child from `writes` to `reads`. |
| 3.362.0 | 1.362.0 | 1.362.0 | The issuer requirement of jwt-auth and rh-sso-auth in `deploy/platform-requirements.yaml` names the variable `STEGO_AUTHN_ISSUER` for a service with entities, commands or queries, because the verifier of such a service reads that variable. Before, it named `STEGO_AUTH_ISSUER`, which such a service does not read, so `stego env check` passed an environment file whose `STEGO_AUTHN_ISSUER` named another issuer. Now `stego env check` refuses a file whose `STEGO_AUTHN_ISSUER` differs from the `issuer` of its issuer entry. The requirement of oidc-auth, the generated code and the variables that a service reads do not change. | Run `stego apply`, then `stego env check` for each environment. When it refuses `STEGO_AUTHN_ISSUER`, correct the value that is wrong: the variable or the `issuer` of the entry. See [The environment file](environment-file.md). |
| 3.363.0 | 1.363.0 | 1.363.0 | Runtime v0.268.0. It holds each change of 3.362.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.268.0 at h1:h651lE/XWsoHpvuGBYqGSSNzB2XJD3OExOUPjnuMBKA=. The packages audit, authz, command, idempotency, lease, manifest, outbox, query and service change. The components rest-api 4.55.0, command 1.38.0, worker 0.9.0, audit-log 1.3.0, idempotency 0.6.0, tenancy 2.0.1, browser-backend 4.25.0, typescript-sdk 1.9.0 and go-sdk 3.3.0 go with it. The migration Job of each service gets a new name and runs again. | Do what the rows of this version below say. |
| 3.363.0 | 1.363.0 | 1.363.0 | **Security fix: take it on each deployed browser service.** browser-backend 4.25.0. (1) About 24 slow requests of anyone, with no account, shut out each user and each login of an instance. A sign-out form must now come in 5 seconds. (2) A stranger who started about 4 logins a second stopped each new login. A start of a login now writes nothing to the database. (3) 16 callbacks with made-up codes at one time, a burst of renewals, or an identity provider that could not be reached signed people out. Such a renewal, also with a 429, 502 or 503 of the provider or of a proxy in front of it, now keeps the session and answers 503 with `Retry-After: 1`, so a page must try again after a 503. Each instance exchanges at most 8 codes at one time; a callback above that gets 503 and works when it is loaded again. During the rollout, a login that starts on a new pod and comes back to an old pod gets 400 one time: start it again. The same is true after a rollback. An old pod stays open to these faults until it stops. It also counts the used logins of new pods, so a service with 1,000 sign-ins in 10 minutes can refuse new logins on its old pods during the rollout, and for up to 10 minutes after a rollback. | Take it on each deployed browser service. A page of your own must try again after a 503. A proxy in front of the service must accept response headers of 8 KB (NGINX: `proxy_buffer_size 8k`). |
| 3.363.0 | 1.363.0 | 1.363.0 | **Fix: a declared invariant reaches the database.** The archetypes from rest-crud 3.306.0 (rpc-service and browser-service 1.306.0) to 3.362.0 (1.362.0) left each declared `invariants:` entry out with no message. | A service that declares no invariant: none. A service that declares one and has a released database: find the rows that break the rule first, then add its unique change; see [An invariant that an earlier release left out](schema-changes.md#an-invariant-that-an-earlier-release-left-out). A `sum_limit` cannot be added to a table with rows: remove it and use a slot binding. |
| 3.363.0 | 1.363.0 | 1.363.0 | **Breaking for consumers of change events.** A delete removes what the service stored of the row; see [What a delete leaves](operations.md#what-a-delete-leaves). The event of a delete holds null for each `pii` field: tell the consumers to find the copy by its ID. A retry after a delete gets 410 `idempotency-answer-erased`, and a change too large for its audit record gets 413. During the rollout, and after a rollback, run no delete that a person asked for: a pod of the release before closes no stored answer and no slot message, and a second delete cannot repair it. When one ran, follow the steps at the end of What a delete leaves. Slot messages that waited or were parked before the upgrade are in clear, and a delete does not change them. Change events that were delivered before the upgrade keep their values for up to 7 days. **The default audit sink now drops entries when the audit retention ends:** export them before the upgrade when someone needs them longer. Roles that read its table keep their access; make a view or a publication of your own on `stego_audit_sink.entries` again. | Tell the consumers of the events to find their copy by its ID. Export the audit entries that someone needs longer than the audit retention before the upgrade. Make a view or a publication of your own on `stego_audit_sink.entries` again after it. Run no delete that a person asked for during the rollout, or after a rollback. Before a rollback, let the slot messages drain, because the older release cannot run a sealed one. See [What a delete leaves](operations.md#what-a-delete-leaves). |
| 3.363.0 | 1.363.0 | 1.363.0 | A collection can serve the operations `activity` and `viewers`: who changed and who viewed a row. A service that declares neither has nothing to do, but `architecture/architecture.json` has schema version 4, and a reader of an older STEGO refuses it. | A service that declares neither: none. To serve them, take this version first in a release of its own; see [Serve who changed and who viewed a row](#serve-who-changed-and-who-viewed-a-row), also before a rollback. |
| 3.363.0 | 1.363.0 | 1.363.0 | The service, an entity and a field can get a new name. `stego compat`, `plan` and `apply` name the `id` line before they name a drop, and tell that the contract step of a drop deletes the values for good. | None until you give something a new name. Then write the first name as its `id`, and the table, the column, the grants and the events stay; see [Give a field or an entity a new name](schema-changes.md#give-a-field-or-an-entity-a-new-name). |
| 3.363.0 | 1.363.0 | 1.363.0 | A delete of a row that other rows refer to answers 409 with the code `reference.in_use`, and gRPC FailedPrecondition. Before, it answered 500. | A client that looks for the 500 of such a delete looks for the 409 and its code. |
| 3.363.0 | 1.363.0 | 1.363.0 | Lists by resource search no longer fail for a person with grants in more than one tenant, or when a client changes the page size. A cursor of such a list from before the upgrade gets 400: start the list again. A list with no order of an entity with small expected cardinality now comes in the order of the key, and refuses more than 10,000 visible rows. | Let SpiceDB give 1000 results (`--max-lookup-resources-limit`, its default). Declare an entity large when a person can see more than 10,000 of its rows. A client starts a list again when its old cursor gets 400. |
| 3.363.0 | 1.363.0 | 1.363.0 | `stego validate` and `plan` give the warning `permission-ungranted` for a permission that nobody can hold. They refuse an entity with two parts that write one relation, which stopped the service at its start before. tenancy 2.0.1 keeps the login that a deployment gave a role. | Give each part of an entity a relation of its own. To switch a login off, use `ALTER ROLE ... NOLOGIN`, because a later run of the migration no longer does it. |
| 3.363.0 | 1.363.0 | 1.363.0 | A repository can hold more than one service. | None for a repository with one service. A CI checkout of a change that adds a service needs the whole history and the default branch; a check of a service that is there already does not. A service that main removed and that comes back needs `--base` with the last commit that held it. |
| 3.364.0 | 1.364.0 | 1.364.0 | Runtime v0.269.0. It holds each change of 3.363.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.269.0 at h1:wAen7I/FC8vTVzmYuKBLCUKCBgsxwlt2+wMTCm9BJpo=. Runtime v0.269.0 is v0.268.0 with the third release train: the invitations and the roles of a tenant, a second sign-in, several sign-in providers, large files, one SpiceDB for each service, the end of a tenant claim, and the retiring of a background job. | Do what the rows of this version below say. |
| 3.364.0 | 1.364.0 | 1.364.0 | An entity can have file fields, and a command can take files. With `files: {object_storage: true}` the files are in a bucket, and `scan` on a field checks each file for malware. A reference can declare `at_most`, the largest number of rows under one row. | None for a service that declares no file. See [Files](files.md) and [Files in object storage, and a malware scan](object-storage.md): object storage and the scan need their settings in the deployment before the release starts. Before you go back to a release without object storage, set `STEGO_FILES_HOME=database` and wait until the bucket holds no file. |
| 3.364.0 | 1.364.0 | 1.364.0 | The migration job keeps a record of the destinations of the outbox, and stops a release that takes a job out while messages wait for it (fault `outbox.job_not_drained`). The first run of this version has no record yet, so it stops for each open message of a destination that the release does not have. New: the gauge `outbox.open`, and the log lines `worker.retiring` and `outbox.stranded`. | Remove a worker with a `consumes` trigger in two releases: first what sends to it, then the worker with its relation. See [Remove a worker](workers.md#remove-a-worker). |
| 3.364.0 | 1.364.0 | 1.364.0 | spicedb-authz 1.10.0: the operation-to-permission table of the service has an entry for the resolve of the failed messages of a job that retires, which the permission of Retire decides. Who may call it does not change. | No action. |
| 3.364.0 | 1.364.0 | 1.364.0 | The relationships of a new row no longer wait behind the removals of a large delete: a delete of thousands of rows held back each row that was made after it. The migration job adds the column `yields` and the index `messages_destination_ahead` to the table of the outbox. | No action. |
| 3.364.0 | 1.364.0 | 1.364.0 | **Breaking.** There is one way to a tenant, and several people can share one (ST-SUP-Q326, ST-SUP-Q327). The service keeps a list of who belongs to which tenant, and no claim of a token gives a tenant: `tenancy.claim` is refused, and a token needs no such claim. Each request names its tenant with the header `Stego-Tenant`, or the metadata `stego-tenant` over gRPC, and the service serves it only when the verified person belongs to that tenant: 400 `tenant.required`, 403 `tenant.not_provisioned`. A person is an account, a random UUID that the service makes, with one sign-in or more: the grants, the memberships and the audit rows hold the account, and not the issuer and the `sub`. `tenancy.provisioning.admin` is required, and a declaration that states no tenancy or no provisioning gets a default one, in which the people that `STEGO_PROVISIONING_OPENERS` names open a tenant with a random ID. Its schema needs `relation admin`, `relation operator` and `relation opener` on `service`. `STEGO_PROVISIONING_OPERATORS` names the operators in the deployment: the list is exact, and the first run removes each other holder. New routes: `GET <base path>/stego/my-tenants` and `POST <base path>/stego/tenants/{tenantId}/admins`. With `tenancy.members`, the people of a tenant invite each other with a link of your app, give and take roles of your own choice and remove a person; nobody gives more than they have, which `stego validate` proves on the schema, and these acts ask for a sign-in from the last 15 minutes. The migration job adds the tables `stego_accounts`, `stego_sign_ins`, `stego_members` and `stego_openings`, and with `members` four more. The CLI takes `--tenant`, the clients take the tenant as a parameter, and the browser backend forwards the header. `stego compat` warns of a role that leaves the declaration. | Take `claim` out of the declaration, name `admin` in the provisioning, and send `Stego-Tenant` from each client. The first release with this change needs one entry in `service.yaml`, because `stego compat`, `plan` and `apply` refuse a new parameter that each request must have: `api_breaks: [{parameter: Stego-Tenant, reason: each request names its tenant from this release on}]`. Take it out after that release. See [Let several people share one tenant](tenant-members.md), and for a service that has data [Move a service from the tenant claim](tenant-members.md#move-a-service-from-the-tenant-claim). |
| 3.364.0 | 1.364.0 | 1.364.0 | The verifier reads `auth_time`, and the browser backend can lead a person to a new sign-in. With runtime v0.269.0 and browser-backend 4.27.0. No operation asks for a recent sign-in yet, and there is no setting. **One new refusal:** a token whose `auth_time` is later than the clock with the skew gets 401 with the reason `sign-in time` in the line `authn.token.refused`; a token with none, or with one that is not a whole number of seconds, is taken as before. browser-backend emits other files in each service that has it: when an API answers 401 with the challenge `insufficient_user_authentication` of RFC 9470, the session now stays and the browser gets `error: sign_in_not_recent` with a `login_url` that has a query. A page that reads only the status 401 and opens `/auth/login` by itself must read `login_url`. When another person signs in at that link, the browser comes to `/` and not to `return_to`. The session table and the key file do not change. | [Let the provider tell when a person signed in](operations.md#let-the-provider-tell-when-a-person-signed-in) |
| 3.364.0 | 1.364.0 | 1.364.0 | oidc-auth 0.4.0 takes the issuer and the audience from the deployment when the declaration states none (decision ST-SUP-Q311 (b)), as jwt-auth does: `STEGO_AUTHN_ISSUER` and `STEGO_AUTHN_AUDIENCE`. The service then finds the key set through the discovery document of that issuer, and it refuses to start without one of the two settings. A declaration that states both generates the same code as before. rh-sso-auth still needs both in the declaration. | None. To move the provider's address out of a public repository, see [Name the sign-in provider in the deployment](operations.md#name-the-sign-in-provider-in-the-deployment-oidc-auth). |
| 3.364.0 | 1.364.0 | 1.364.0 | A service can tell apps where to sign in (decision ST-SUP-Q312): with the new setting `STEGO_PUBLIC_URL`, it answers the protected resource metadata of RFC 9728 at `/.well-known/oauth-protected-resource`, with the public URL and the issuer. With runtime v0.269.0, jwt-auth 3.1.0, oidc-auth 0.4.0 and rh-sso-auth 3.2.0. Without the setting nothing new is public: the path answers 404, where a request with no token got 401 before. | None. To use it, see [Tell apps where to sign in](operations.md#tell-apps-where-to-sign-in), and let the ingress pass the path on. |
| 3.364.0 | 1.364.0 | 1.364.0 | One service can trust 1 to 10 sign-in providers. With `provider_list: true` of oidc-auth, the deployment gives the list in the file of `STEGO_SIGN_IN_PROVIDERS_FILE`, and the service checks each token with the settings and the keys of the one provider that its issuer names. A provider that is away stops nobody else. In each service, a token that the service cannot check because the keys of its provider are away gets 503 with `Retry-After` (`UNAVAILABLE` over gRPC) and not 401, so an outage of the provider signs nobody out. `slots.Identity.UserID`, and `created_by` and `updated_by` of a caller with no verified e-mail address (`email_verified` is true in the token), hold the ID of the account of the caller and not the `sub` of the token, because two providers can give one `sub` to two people. | A fill that reads `UserID` of a slot request as the `sub` of the provider must take the account ID. To trust more than one provider, see [Let one service trust several sign-in providers](operations.md#let-one-service-trust-several-sign-in-providers-oidc-auth). |
| 3.364.0 | 1.364.0 | 1.364.0 | A service counts the requests of each caller and of each tenant (decision ST-SUP-Q330): 20 a second with a burst of 200 for a caller, and 200 a second with a burst of 1,000 for a tenant. A service that states no `rate_limits` only counts and reports the requests over a limit, and refuses none; `stego init` writes `mode: enforce` for a new service. The new setting `STEGO_RATE_LIMITS` changes the mode and the numbers of one deployment. Each generated client knows the answer 429 with `Retry-After`. In each mode, while another tenant is active, one tenant holds at most three quarters of the main database pool of a process (ST-SUP-Q331) and of the calls and streams of its gRPC server; a tenant that is alone uses the whole pool, all calls and 28 of the 32 streams. A request that gets no connection in 5 seconds is answered 503 with `Retry-After`. | None to upgrade. `stego validate` warns until the declaration has `rate_limits`: read the counts in the mode `report`, and then write `mode: enforce`. Generate each client again before that. For a service with one large tenant, set `STEGO_DATABASE_TENANT_CONNECTIONS` higher or raise the pool. See [Limit requests](commands-queries-workers.md#limit-requests) and [The connections of one tenant](delivery.md#the-connections-of-one-tenant). |
| 3.364.0 | 1.364.0 | 1.364.0 | A person can add a second sign-in to their account, or take one off, with three new routes under `<base path>/stego/my-account`. The migration job makes one more table and three functions, so run it before the new service starts. | No action, unless your app shall offer it: see [Let a person change how they sign in](tenant-members.md#let-a-person-change-how-they-sign-in). |
| 3.364.0 | 1.364.0 | 1.364.0 | The limit of a caller counts a person by their account, so two sign-ins of one person have one limit; before, each had its own. A sign-in with no account still counts by its issuer and subject. With the runtime library. | A deployment with `callers` in `STEGO_RATE_LIMITS` must name each caller again: `user:<account>`, as the event `request.over_limit` shows it, or `<issuer> <subject>` for a program with no account. The process does not start with a subject alone. See [Change the rate limits of a deployment](operations.md#change-the-rate-limits-of-a-deployment). |
| 3.365.0 | 1.365.0 | 1.365.0 | Runtime v0.270.0. It holds each change of 3.364.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.270.0 at h1:BSHlE9pPzO5Dzj+l5NA5fhZT0cvZZ02EJ280ae5ukus=. The runtime has the new packages apiversion, companydomain and scim, and the packages audit, authn, authz, cli, command, files, grpc, health, idempotency, otel, query, rowversion, service, tenant and tracing change. The components rest-api 5.0.0, command 1.41.0, query 1.15.0, worker 0.11.0, postgres-adapter 7.3.0, browser-backend 4.28.0, typescript-sdk 1.12.0, go-sdk 3.5.0, cli-application 2.3.0, grpc-application 3.3.0, tenancy 2.3.0, spicedb-authz 1.11.0, idempotency 0.7.0, jwt-auth 3.2.0, oidc-auth 0.5.0 and rh-sso-auth 3.3.0 go with it. The rows of this version below tell what to do. `architecture/architecture.json` has schema version 5, which `stego apply` writes. `stego validate` gives the warning `move-access` for each reference where the new check of a move can change who may move a row. | Do the action of each row below, then run `stego apply`. For the warning, see [Check who may move a row out of its parent](#check-who-may-move-a-row-out-of-its-parent). |
| 3.365.0 | 1.365.0 | 1.365.0 | **Breaking for each client.** Each change of a stored row names the version of the row that it was made on. Send the `ETag` of the last read, or the member `version` in double quotes, in `If-Match` with each update, patch and delete, with each upsert of a row that exists, and with each command that changes the row that it names (over gRPC the metadata `if-match`). A change with no version answers 428 `row.version_required`, and one on an old version answers 412 `row.version_changed`: read the row again and make the change on it. Each row of an answer has the new member `version`. See [The version of a row](row-versions.md). | Generate the clients again and deploy them with the service: the TypeScript client takes the row that was read as `read`, the Go client has `IfMatch`, and the CLI reads the version itself. Change each other client. Remove the line `concurrency` of a collection. When `CORS_ALLOWED_HEADERS` is set, add `If-Match` and `If-None-Match` to it. |
| 3.365.0 | 1.365.0 | 1.365.0 | **Breaking.** The base path of a service with HTTP routes ends in `/v` and the number of the major version of its API, and one program can serve two versions (ST-DECL-INV129). `stego validate` refuses a `base_path` with no number. `stego compat`, `plan` and `apply` refuse a release that takes something out of a version, or that stops a version before its last day. | See [Give the base path a version](#give-the-base-path-a-version). |
| 3.365.0 | 1.365.0 | 1.365.0 | A start waits for what comes back. While the database, SpiceDB, the key document or the migration job is away, the pod is alive and not ready; before, it stopped. `/livez` answers from the first moment. The start still stops for what only a person can repair, and names the object and the remedy. A login that the database refuses gives the fault `database.authentication` and not `database.connection`. A wrong preshared key of SpiceDB stops the api mode too. See [A start that waits and a start that stops](delivery.md#a-start-that-waits-and-a-start-that-stops). | A script that waits for the service must read `/readyz`. An alert on restarts no longer sees such an outage: alert on the line `service.start.waiting`. `PORT` must be a number from 1 to 65535: a name and 0 are refused. |
| 3.365.0 | 1.365.0 | 1.365.0 | A write that moves a row out of its parent also decides the permission of the reference on the old parent. Before, a caller with rights on the row alone could take it out. Such a write now answers 404. | See [Check who may move a row out of its parent](#check-who-may-move-a-row-out-of-its-parent). |
| 3.365.0 | 1.365.0 | 1.365.0 | The rows of an entity can be a tree, such as folders, and a file field can keep each version of its file with `versions: keep`. A delete of a row of a tree takes the rows below it. | None for a service that declares neither. See [Trees](trees.md) and [Files](files.md). |
| 3.365.0 | 1.365.0 | 1.365.0 | The people of a company can join a tenant without an invitation (ST-SUP-Q344), when the declaration gives `tenancy.members.join`: `domain`, by a domain that an administrator proves with a record in DNS, and `directory`, by SCIM 2.0 from a directory such as Entra or Okta. A service that declares neither serves no new route. A command that erases a person calls `ForgetPerson`, which also deletes what a directory sent of them. Before a rollback to an earlier release, know that it reads no change of a directory: whom the directory ends in that time stays in until the newer release runs again. | A service that declares neither: none. To use it, take this version first, then add `join` and, for each sign-in provider, the claims that tell the company of a person, `STEGO_AUTHN_COMPANY_DOMAIN` and `STEGO_AUTHN_COMPANY`; with no setting nobody joins by a domain. The controller must reach a DNS resolver. See [Let the people of a company join](company-join.md), also before a rollback. |
| 3.365.0 | 1.365.0 | 1.365.0 | The browser backend lets a signed-in person add a sign-in of another provider to their account, with the routes `/auth/attach`, `/auth/attach/start` and `/auth/callback/<name>`, when `STEGO_SIGN_IN_PROVIDERS_FILE` names a list with `browser` clients, and sign in there with `/auth/login?provider=<name>`. An API that asks for a recent sign-in no longer ends the session: the answer is 401 `sign_in_not_recent` with a `login_url`. `GET <base path>/stego/my-account` also gives `change_until` and `sign_in_max_age`. The browser backend refuses a page that sends a token to `<base path>/stego/my-account/sign-ins` itself. | No action, unless your app shall offer it: see [Add a sign-in in the browser](tenant-members.md#add-a-sign-in-in-the-browser). |
| 3.365.0 | 1.365.0 | 1.365.0 | **Fix.** A member with many rows in other tenants can no longer slow down the lists of others. A long list also no longer shows a row whose removal landed while the list ran. One person runs one long list at a time on each replica. This is for services with an entity of `expected_cardinality: small`. | None for most services. A list of such an entity has one more answer, 429 with the code `rate.search_limited` and `Retry-After`, in the OpenAPI document too. Generate the clients again: the CLI, the Go SDK and the TypeScript SDK know the code. A client of your own sends the request again after that time. |
| 3.365.0 | 1.365.0 | 1.365.0 | **Fix.** Two people can change one row at the same moment. Before, and in each older version too, each request held the lock that stopped the write of the other, until the database ended one of them: a client saw a wait of about a second, or 409, also with the right version of the row. Now the requests take turns: the first one is made, and the next one answers 412 when it names an old version. | Run `stego apply` and deploy the service: the repair is in the generated code, and a new runtime alone does not bring it. |
| 3.365.0 | 1.365.0 | 1.365.0 | **Fix.** A create or a change of a row whose two references name one row is written. Before, it answered 500. Each reference is still decided with its own permission. | No action. |
| 3.365.0 | 1.365.0 | 1.365.0 | **Fix.** A service with a tree can declare a query. Before, `stego validate` refused it. | No action. |
| 3.365.0 | 1.365.0 | 1.365.0 | A long upload or download ends at once when the store of the permissions answers no, and within 10 minutes after a sign-out. The cleaning of files removes nothing when the database hides rows from it, or when more than 10 percent of the files would go, and it tells the reason in the log and in the health of the controller. | None. Before a large delete that you want, set `STEGO_FILES_REMOVE_SHARE`; see [Files](files.md#run-a-service-with-files). |
| 3.365.0 | 1.365.0 | 1.365.0 | The two probes of a `browser-service` in the generated Kubernetes base use HTTPS. Before, they used plain HTTP, which the service does not serve, so Kubernetes restarted its pods again and again. | For a browser-service: run `stego apply` and deploy the base. An overlay that patches `scheme: HTTPS` into the probes keeps working, and you can take the patch out. See [Probes and modes](delivery.md#probes-and-modes). |
| 3.365.0 | 1.365.0 | 1.365.0 | Each caller may send at most 10 secrets of an invitation in a minute to `POST <base path>/stego/invitations/accept`. More answer 429 `rate.caller_limited`, also with `rate_limits: {mode: none}`. | None for an app where people accept one invitation at a time. A test that accepts many as one person must wait or use more people. |
| 3.365.0 | 1.365.0 | 1.365.0 | A collection, a role, a ledger account, a transfer code, a destination and each other part with a name can get a new name, as an entity and a field can: write the first name as its `id` (ST-DECL-INV125). `stego compat`, `plan` and `apply` refuse an ID of the base that the head does not have. | None for a service that renames nothing. See [stego compat](compat.md). |
| 3.366.0 | 1.366.0 | 1.366.0 | Runtime v0.271.0. It holds each change of 3.365.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.271.0 at h1:wEhCo/YVhh8UIRu4f56GCSHp1Ii+ip4QHKrTvS484CE=. The packages account, authn, authz, command, health, idempotency, manifest, outbox, probe, query, service and tenant of the runtime change. The components rest-api 5.1.0, command 1.42.0, query 1.16.0, worker 0.12.0, postgres-adapter 7.4.0, browser-backend 4.29.0, grpc-application 3.4.0, tenancy 2.4.0, spicedb-authz 1.12.0 and idempotency 0.8.0 go with it. The rows of this version below tell what to do. `architecture/architecture.json` has schema version 6, which `stego apply` writes. | Do the action of each row below, then run `stego apply`. |
| 3.366.0 | 1.366.0 | 1.366.0 | A tenant can share one row with a person outside it, a guest (ST-SUP-Q334), with `tenancy.guests` and the `shares` of an entity. A person of the tenant makes an invitation to the row, and the guest sees that row and the rows below it, and nothing else. The tenancy component gives the routes for the invitations and the shares. A service that does not declare guests does not change. | None. To use it, take this version first. Then add `definition guest {}` and the relations of the shares to the schema, and `tenancy.guests` and `shares` to the declaration. While a release before it still serves, no guest reaches a row. See [Say what a guest of another company may see](guests.md). |
| 3.366.0 | 1.366.0 | 1.366.0 | An entity can have a trash and an archive: `trash: {keep_for: 30d}` and `archive: true` (ST-DECL-INV128, ST-SUP-RC20-OC75). Its collections can then have the operations `trash`, `restore`, `list_trash`, `archive`, `unarchive` and `list_archive`, the repositories of its fills have `Trash`, `Restore`, `Archive`, `Unarchive` and `With`, and a job deletes each row whose time in the trash has ended. A service that declares neither setting keeps its generated files. | None. To turn one on for an entity with rows, declare a schema change of the kind `trash` or `archive` (see [Trash and archive steps](schema-changes.md#trash-and-archive-steps)). Give the operations to your users only when no pod of the release before runs: such a pod still shows a row in the trash and still changes a row in the archive. In a service that erases the data of a person, read with `With(command.Trashed \| command.Archived)` (see [Trash and archive](trash-and-archive.md)). |
| 3.366.0 | 1.366.0 | 1.366.0 | **Fix.** One person runs at most three lists of one entity with `expected_cardinality: small` at a time on each replica, as a member and as a guest together. The next one waits, and after 5 seconds it gets 429 `rate.search_limited` with `Retry-After`. Before, many short lists of one person could slow down the reads of others. | No action for most services. A program that lists one entity many times at one time with one account must send a request with this answer again after the time of `Retry-After`. See [Commands, queries and workers](commands-queries-workers.md). |
| 3.366.0 | 1.366.0 | 1.366.0 | The outbox waits between two attempts when a destination gives no clear answer, such as a lost connection or a timeout: the second attempt comes at once, and each later one waits twice as long as the one before, up to 5 minutes. Before, each attempt came at once, so a destination that was down got many attempts a second, and a message that need not land used its 25 attempts in less than a second and was parked. A message for SpiceDB waits at most 2 seconds after each failed attempt; before, it waited up to 5 minutes after a refusal. The service also connects to SpiceDB again within about 2 seconds after an outage; before, it could answer 503 for up to 2 minutes more after a long one. With the runtime library. | No action. Look for messages that an earlier outage parked with the cause `attempts_exhausted`, and send them again: see [See and resolve the parked messages](commands-queries-workers.md#see-and-resolve-the-parked-messages). |
| 3.366.0 | 1.366.0 | 1.366.0 | `stego validate` refuses a declaration that the service or its migration job would refuse at the start: a `max_length` out of 1 to 10485760, an `error_type_base` that is not an absolute URL with a host, a NUL byte in a text, a default that PostgreSQL cannot read as its type, more than 24 outbox destinations, a table of more than 1600 columns or an index of more than 32, and an entity with the table name of a runtime table in the same schema, such as Lease. Entities such as Value, Message and AuditLog now work. | No action for a service that starts. Such a declaration did not start before; repair what the refusal names. |
| 3.366.0 | 1.366.0 | 1.366.0 | The new browser-backend waits, alive and not ready, while its session table, its database or its identity provider is away; before, it stopped. So a pod can start before the migration Job. Each refusal of the session table gives a remedy, and a missing table also gives the cause `table_missing`. A refused issuer, certificate or discovery document gives the fault `authn.discovery`, and a refused client ID, client secret file or CA file of the issuer gives `browser.settings`; before, the record gave the stage alone. The migration Job gets a new name and runs again; it changes nothing. | A script that waits for the browser service must read `/readyz` and not `/livez`. Alert on the line `service.start.waiting`, and not on restarts. |
| 3.366.0 | 1.366.0 | 1.366.0 | `stego apply` and `stego build` run the start check of your service: the service binary with the argument `check`, which needs no setting and no network. A declaration that would stop the service at its start now fails there, with the reason. The check runs the fills and the modules of your service on the machine that runs the command, shut in a root folder of its own with no network (Linux). On another host it does not run unless you give `--check-start-unconfined`, which gives that code all rights of your user. The build of the `Containerfile` runs the check too. Before the Go modules are on your machine, apply prints one line that the check did not run. See [Check the start before a release](delivery.md#check-the-start-before-a-release). | Run `stego apply`, and commit `out/main.go`, `out/internal/stegoruntime/runtime.go` and the `Containerfile`. Build the image with the network off: in the hermetic mode of Konflux, or with `--network=none`, because the check runs code of your fills and modules in that build. Give a CI job that runs `stego build` no signing key and no token that can publish. A constructor or a package initialisation of a fill must not need a setting, a file or the network, because the check runs it with an empty environment. In your pipeline, run `./service check`, and run `./service migrate` on a new empty database, before a release. |
| 3.366.0 | 1.366.0 | 1.366.0 | A service with `tenancy.members` has a way back for a person who lost their sign-in. An administrator of their tenant makes a recovery, and the person adds a new sign-in to their account with its secret. Each older sign-in of the account ends then. It works only for a person who is in that one tenant. `tenancy.members.recovery_wait` sets how long a recovery waits before it is good; the default is no wait. See [Give a person their account back](tenant-members.md#give-a-person-their-account-back). | Run `stego apply`, and let the migration Job finish: it adds the table `stego_recoveries`. No change of the declaration is needed. STEGO sends no message about a recovery, so show `open_recovery` and `recovery` of `GET <base path>/stego/my-account` in your app. |
| 3.366.0 | 1.366.0 | 1.366.0 | A reference can declare `follows: true`: a delete of a project then takes its tasks and their comments with it, with no limit on their number. The rows are gone for each caller at the answer of the delete, and a worker deletes them in steps. With no `follows`, a delete is refused with 409 `reference.in_use` as before. A service that declares none keeps its tables and its answers. | None to upgrade. To use it on tables with rows, declare a `follows` step (see [Follows steps](schema-changes.md#follows-steps) and [Rows that go with another row](follows.md)). |
| 3.366.0 | 1.366.0 | 1.366.0 | The schema change `unfollows` takes `follows: true` off a reference in two releases. The first one refuses the delete of a row with such rows, with 409 `reference.in_use`, and ends each delete that began before. The migration job of the second one refuses while a deleted row is left. An entity or a reference that an add step brought can now get a `follows` or a `tree` step in a later release; `stego validate` refused this before. | None to upgrade. To switch `follows` off, see [Unfollows steps](schema-changes.md#unfollows-steps). |
| 3.367.0 | 1.367.0 | 1.367.0 | Runtime v0.272.0. It holds each change of 3.366.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.272.0 at h1:9DBSwZYWDWBMKUumqZah8014XPCInDhMSZXcysRFt7k=. The packages authz, command, controller, grpc/process, health, service and tenant of the runtime change. The components rest-api 6.0.0, command 1.43.0, controller 2.2.0, grpc-application 3.5.0, grpc-processes 1.13.0, idempotency 0.9.0, kubernetes-service 4.1.0, spicedb-authz 1.13.0, tenancy 2.5.0 and typescript-sdk 1.13.0 go with it. The rows of this version below tell what to do. | Do the action of each row below, then run `stego apply`. |
| 3.367.0 | 1.367.0 | 1.367.0 | **Breaking.** A person is an ID, never an e-mail address (ST-SUP-Q354). `created_by` and `updated_by` get the permanent ID of the account, and only a field with `value_from` gets it: `caller_id` for who made the row, and the new `last_caller_id` for who wrote it last. Before, STEGO filled a field of one of these two names with the verified e-mail address of the caller. Checking refuses a field of one of these names that has neither `value_from` nor `writable: never`, and `stego compat` refuses `value_from` on a field that has rows. | For a service that declares `created_by` or `updated_by`: see [Name people by ID](#name-people-by-id). None for other services. |
| 3.367.0 | 1.367.0 | 1.367.0 | A gRPC process and a controller wait at their start, alive and not ready, while an outage that ends by itself lasts, such as a database that restarts; before, they stopped and Kubernetes started them again. A process that stops writes one line with the stage and the fault. The startup probe of a gRPC process asks `/livez`, so a process that waits is not restarted. | No change of the declaration is needed. `Open` of a gRPC process and the callback of a controller can run more than once: close what they opened when they return an error, and return the error of the database or the network as it is, or wrap it with `%w`. An alert on restarts does not see such an outage now: watch the readiness too. See [A start that waits and a start that stops](delivery.md#a-start-that-waits-and-a-start-that-stops). |
| 3.367.0 | 1.367.0 | 1.367.0 | An administrator of a tenant can stop and allow the sharing with guests, with two new routes, `GET` and `POST /stego/guest-sharing` (ST-SUP-RC27-OC43). `tenancy.guests.new_tenants` says how a new tenant starts. The migration job stores a choice for each tenant, and a tenant that has a share or an open invitation allows guests. The worker role gets the right to ask whether its tenant allows guests. A service that does not declare guests does not change. | None, when new tenants may have guests. Else write `new_tenants: not_allowed`. Show the choice to your administrators only when each replica and each worker runs the new release: until then a worker of before does not ask for it. See [Let a company forbid guests](guests.md#let-a-company-forbid-guests). |
| 3.368.0 | 1.368.0 | 1.368.0 | Runtime v0.273.0. It holds each change of 3.367.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.273.0 at h1:tvqgTxYvDv+Xw3jwl1wRnta4ztNZr/Q2agRUhcCgZkI=. The packages audit, authz, command, idempotency, lease, ledger, manifest, pgconn, service and tenant of the runtime change. The components audit-log 1.4.0, command 1.44.0, ledger 0.3.0, postgres-adapter 7.5.0 and spicedb-authz 1.14.0 go with it. | Do the action of the row below, then run `stego apply`. |
| 3.368.0 | 1.368.0 | 1.368.0 | **Breaking for each database: the service stops for a short time while the tables move, and the release before refuses a moved database.** The tables of stego move from the schema `public` to the schema `stego`, and `public` holds only your entities. So an entity can have any name, such as `Lease`. The migration Job of this version stops on a database of a release before, with the fault `runtime_schema.not_moved`, before it changes anything. | Stop the service for a short time and let the Job move the tables, once for each database. See [Move the tables of stego to their own schema](#move-the-tables-of-stego-to-their-own-schema). A new database needs nothing. |
| 3.369.0 | 1.369.0 | 1.369.0 | Runtime v0.273.1. It holds each change of 3.368.0 too. The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` v0.273.1 at h1:/en9MfaMPWFN6MG/UQJO+RjBM9ID4j6xxic5Gz4/cvE=. Runtime v0.273.1 is v0.273.0 with a test of the package controller changed (the check that an observation waits for its callbacks runs on the clock of testing/synctest); no package of the runtime changes. | None. |
| 3.370.0 | 1.370.0 | 1.370.0 | rest-api 6.1.0, with Runtime v0.273.1: the runtime library does not change. It holds each change of 3.369.0 too. A declaration can state the version of its API: `api_version` beside `base_path`, and in each entry of `earlier_versions`. The OpenAPI document states it in `info.version`. With none, the document of a later major version states the first version of its address, such as `2.0.0`; before, each document said `1.0.0`. | None. To state the version, see [Versions of an API](api-versions.md#start-version-2). A tool that reads `info.version` of a service at `/v2` or later sees the new value. |
| each release | each release | - | A release that adds a subscription. | [Add a subscription to a running service](#add-a-subscription-to-a-running-service) |

## Drop the search index of a long text field

Do this once, in the first release at rest-crud 3.283.0 (rpc-service and
browser-service 1.283.0) or later, when `stego compat --base <tag of the
running release>` gives a fault such as `the head relaxes
Organization.description from string, max_length 1000, optional in place,
which no schema step declares; declare a relax with the definition
searchable`.

Why: a release before postgres-adapter 6.34.0 built a search index on each
public string field of a listed entity. A field with a `max_length` over 500
characters has no search index from 6.34.0, so its long values can be
stored. The database of the running release still holds the index, and the
body of its `001_initial` stays as it ran.

1. Find the clients that send `search` or `orderBy` with the field. From this
   release, the list answers them 400 with a detail that names the field.
   Move them to another field, or give the field a `max_length` of at most
   500 instead (a shorter `max_length` is a new field, a copy and a drop).
2. Declare one relax with the item `searchable` for each field that the
   fault names, with its expand step at the end of the schema history:

   ```yaml
   schema_changes:
     - {id: organization-description-relax, kind: relax, entity: Organization, field: description, definition: searchable}
   schema_history:
     - {change: organization-description-relax, phase: expand}
   ```

3. Run `stego compat --base <tag of the running release>` again: it gives no
   fault for the field. Deploy. The expand step keeps the index, so the pods
   of the release before can restart, and a rollback to it is possible.
4. When no pod of the release before runs, add the contract step in the next
   release:

   ```yaml
   schema_history:
     - {change: organization-description-relax, phase: expand}
     - {change: organization-description-relax, phase: contract}
   ```

   `stego plan` lists the step, whose migration is
   `DROP INDEX IF EXISTS public."organizations_description_search";`. Deploy.
   The migration job refuses while a pod of a release before the expand step
   reports itself, and names it; then it drops the index, and keeps each row.
   From this step, a long value of the field is stored.

A drop or a retype of a long text field, and a dropped entity, also keep the
search index of the base: `stego compat` asks for the item `searchable` at the
end of the `definition` of the drop or the retype, and for `searchable: true`
on the field of the dropped entity, with the text to write. Add it, also to a
drop that the base already declares.

See [Relax steps](schema-changes.md#drop-the-search-index-of-a-field).

## Name people by ID

Do this when `stego validate` says that the field `created_by` or `updated_by`
has no `value_from`. The steps delete nothing, and the release before can run
beside the new one.

Why: an earlier STEGO filled these two fields with the e-mail address of the
caller. A person can change an address, and it can go to another person. One
column must not hold addresses and IDs, because nobody could tell them apart. So
the IDs get two fields of their own, and the old values stay where they are.

1. Keep each old field, so that no request and no release writes it again, and
   add the two new ones:

   ```yaml
   fields:
     - {name: created_by, type: string, default: "", writable: never}
     - {name: updated_by, type: string, default: "", writable: never}
     - {name: created_by_id, type: string, optional: true, value_from: caller_id}
     - {name: updated_by_id, type: string, optional: true, value_from: last_caller_id}
   schema_changes:
     - {id: note-created-by-relax, kind: relax, entity: Note, field: created_by, definition: no default}
     - {id: note-updated-by-relax, kind: relax, entity: Note, field: updated_by, definition: no default}
   schema_history:
     - {change: note-created-by-relax, phase: expand}
     - {change: note-updated-by-relax, phase: expand}
   ```

   `stego apply` writes the two add steps of the new fields and their lines of the
   history.
2. Change the app: read `updated_by_id` first, and look the ID up in your own list
   of people. **`updated_by` names the last person from before the upgrade, and no
   longer changes.** For a row with no ID, show the old text.
3. The entity changes, so the evidence of each fill that uses it is old: run
   `stego test` and sign the fills again. Run `stego apply`, then
   `stego compat --base <tag of the running release>`, and deploy.

| A row | `created_by`, `updated_by` | `created_by_id` | `updated_by_id` |
|---|---|---|---|
| Made before, and not changed since | the old text | no value | no value |
| Made before, and changed since | the old text | no value | who changed it last |
| Made after | empty | who made it | who changed it last |
| Made by a pod of the release before, during the rollout or after a roll back | what that release writes | no value | no value |
| Changed by a pod of the release before | `updated_by` as that release writes it | as it was | as it was |

The last line is a limit: after a change by a pod of the release before,
`updated_by_id` names an earlier person until the next change. The audit has each
change.

STEGO does not find the ID for an old text. It keeps no address beside an account,
and an address can have gone to another person. The audit has the actor of each
older write for as long as it is kept.

If an `events` list names an old field, add the new one and raise the version of
the event.

**Take the old fields out soon,** because they hold the addresses of people. Each
field goes with a drop of two steps. The expand step hides the field from each
answer and keeps its values in the database. The contract step, in a later
release, deletes the values for good:

```yaml
schema_changes:
  - {id: note-created-by-drop, kind: drop, entity: Note, field: created_by, definition: "string, after title"}
  - {id: note-updated-by-drop, kind: drop, entity: Note, field: updated_by, definition: "string, after title"}
schema_history:
  - {change: note-created-by-drop, phase: expand}
  - {change: note-updated-by-drop, phase: expand}
api_breaks:
  - {field: Note.created_by, reason: it held the e-mail address of a person}
  - {field: Note.updated_by, reason: it held the e-mail address of a person}
```

See [Drop a field](schema-changes.md#drop-a-field). Name in the definition the
field that stands before the old ones, and leave the two fields out of the entity.

**An app with guests** takes the expand step of the drop in this same release, in
place of step 1's two old fields and their relax, for each entity that a guest can
read. Checking asks for it (ST-DECL-INV134). So no answer shows an address to a
guest or to a member from that release on, and a roll back is still possible.

## Serve who changed and who viewed a row

Do this only when you add the operation `activity` or `viewers` to a collection
(see [Show who changed and who viewed a row](activity.md)). A service that
declares neither gets no new step, no table and no index, and its generated code
stays as it is.

1. Upgrade STEGO first, in a release of its own with no new operation, and wait
   until no pod of the release before runs. Then a rollback in the next steps
   goes to a release that knows the index.
2. Add the permissions to the schema and to the entity, and the operations to
   the collection. Run `stego compat` and `stego plan`, and deploy.
3. The migration job does up to two new steps. The step `audit_activity_index`
   makes the index `audit_event_activity`. PostgreSQL builds the part of each
   month while the service runs, and reads and writes go on. Only the index of
   the whole table, which holds no row, needs a short lock: the job waits at most
   a second for it, and tries again. The step `viewers` makes the table
   `stego_viewers.entries`, and `stego_viewers.forgotten` for the persons that the
   app erased. In a service that has the first table from an earlier release, it
   adds the column `last_downloaded_at`, which holds no value for the time before.
4. The job has 10 minutes. When a large audit needs longer, the job fails with
   the name of the step, and the running release goes on. Run the job again: it
   keeps the index of each month that is done.

While the index is not ready, the pods of the running release can log an alert
that names an index of a month. It ends with the job. During the rollout, a pod
of the release before records no view, and a delete that it runs leaves the
entries of who viewed that row. Nobody can read them, and the controller removes
them when they are old.

**A rollback to a STEGO before this change** sees an index that it does not know:
its migration job refuses, and names the index. Remove the index as the owner
role first, and roll back then. The second statement removes the indexes that a
migration job left on a month when it stopped; the first one does not reach them:

```sql
DROP INDEX IF EXISTS public.audit_event_activity;
DO $$DECLARE r record; BEGIN
  FOR r IN SELECT i.relname FROM pg_inherits p JOIN pg_class c ON c.oid = p.inhrelid
    JOIN pg_index x ON x.indrelid = c.oid JOIN pg_class i ON i.oid = x.indexrelid
    WHERE p.inhparent = 'public.audit_event'::regclass AND i.relname = c.relname || '_activity' LOOP
    EXECUTE format('DROP INDEX public.%I', r.relname);
  END LOOP;
END$$;
```

To stop serving, remove the operations and deploy. The migration job removes the
index and the table when no pod that serves them runs. While one does, it keeps
them, logs `migrate.unserved.kept`, and removes them in the next run. The entries
of who viewed a row are then gone. The audit rows stay.

## Take the code-point order of text

Do this in the release that takes the code-point order (the row with
**Security fix** in the release notes). Take it on each deployed service.

Why: a list compared text in the collation of the database. On a database of
a glibc locale, one compare of two long texts can take seconds, so a search,
or a page in the order of a text field, of long values ran past the
statement timeout of a query and answered 500. From this release a list
compares text in the code-point order, and the search indexes are in the C
collation.

1. Find the clients and the query fills that depend on the order of text in
   the locale of the database. In the code-point order, an upper-case letter
   comes before each lower-case letter (`B` before `a`), and a letter with an
   accent after the letters with none (`z` before `é`). A cursor of the
   release before still pages the list, but its next page starts at the
   code-point position of its last row: during the rollout a client can get
   a row twice or miss one. Read the list from its first page after the
   rollout.
2. Look at the size of the tables of the entities that a collection lists.
   The migration job builds each search index of such a table again with
   `CREATE INDEX CONCURRENTLY`, which blocks no read and no write but reads
   the whole table; on a large table it takes some minutes, within the time
   limit of an index build, 1 h. The job then gives the new index the name
   of the old one in a short transaction, which waits at most 1 s for its
   lock at a time.
3. Deploy as usual. When the migration job stops before its end, run it
   again: it drops a temporary index `stego_cp_...` that is not valid and
   builds it again. Each pod of the release before goes on while the job
   runs, on the old index until the swap.
4. A client that got 500 for a slow search or a slow page now gets 503 with
   `Retry-After` for a statement that runs past its timeout. Treat it as a
   database that cannot serve now.
5. The unique indexes of text keys are rebuilt the same way. For a unique
   index that a `within` reference refers to, the job also drops the foreign
   key of the reference in the short transaction of the swap and adds it
   again `NOT VALID` onto the new index, then validates it. When the job
   stops before the validation, run it again: it validates the key. A row
   that breaks the key, which the old key refused too, stops the job and
   names the key; correct or remove the row and run the job again. A
   declared list of a fill that compares an enum or a string field with `<`
   or `>` now compares in the code-point order.
   This step holds from 3.353.0 too, whose search indexes are in the C
   collation already: its migrations pass the ledger check, and the job
   rebuilds only the unique indexes.

See [The collation of the search indexes](schema-changes.md#the-collation-of-the-search-indexes) and
[The collation of the unique indexes](schema-changes.md#the-collation-of-the-unique-indexes).

## Give each entity a resource type of its own

From rest-crud 3.279.0 (rpc-service and browser-service 1.279.0), two
entities may not name the same `resource_type` (ST-DECL-INV107). Also,
`stego compat`, `stego plan` and `stego apply` refuse a release that changes or removes the resource type of
an entity of the base, or that gives a new entity a resource type that an
entity of the base has, also a dropped one (ST-GEN-INV41).

STEGO cannot yet move the rows of an entity to a new resource type safely,
so do not do it by hand. The reasons:

- The relationships of the rows stay on the old type. No schema step deletes
  them, and an outbox message of the release before can write one again
  after a delete by hand. A row of an entity that later takes the old type,
  with the ID of such a row in the same tenant, takes them and their grants.
- A relationship whose subject is the caller of the create cannot be written
  again from the rows: no row holds that caller. A copy from the old type
  also copies the relationships of the other entity for each pair of rows
  with one ID in one tenant, because the two rows shared one object, and
  nothing tells their relationships apart.
- An entity whose reference names the moved entity, such as a `Comment`
  with `relation note`, keeps its relationships to the objects of the old
  type, and its permissions through them find the old object.
- Between the release that moves the entity and the delete, a new row of
  the other entity with the ID of a moved row takes the old relationships.

Thus a service that `stego validate` refuses with `resource-type-shared`
cannot take this stego release yet. Keep it on the stego release before,
and do not create a row of one of the two entities with the ID of a row of
the other. A later release of STEGO will give a schema step that moves the
rows of an entity to a new type and deletes their old relationships. A
service whose entities each have a type of their own needs no change.

## Move a browser-service database to the owner and migrator logins

Do this once, before the first migration Job of a browser service at
browser-service 1.149.0 or later.

Why: a release before browser-backend 4.6.0 used a LOGIN owner. That login
owned the database and the session table, and your controller or your
database administrator made the table with it. The migration Job of
browser-backend 4.6.0 and later checks a different layout:

- The owner role `<service>_owner` owns the database and the session table.
  It cannot log in, it is NOINHERIT, it has no other attribute, and it is a
  member of no role.
- The migration login `<service>_migrator` is a member of the owner role. The
  Job connects as it and takes the owner role.
- The runtime login `<service>_runtime` is NOINHERIT and a member of no role.
  It has CONNECT on the database, USAGE on the schema `public`, and SELECT,
  INSERT, UPDATE and DELETE on the session table.
- No other role, and not PUBLIC, has a grant on the database or on the schema
  `public`.

On the old layout, the Job stops with this failure record:

```json
{"severity":"ERROR","event.name":"service.failed","stage":"database.schema","fault":"owner","object":"public.stego_browser_sessions","remedy":"the database roles are not the layout of browser-backend 4.6.0 and later: ..."}
```

The fault `login` or `grant` with the same remedy also tells you to do these
steps. The move keeps the session table and its rows. The pods of the running
release connect as the runtime login, so they continue to serve during the
move.

Replace `<service>` with the service name, with each `-` as `_`. Do the steps
in this order:

1. As a database administrator, connected to any database of the server, run:

   ```sql
   -- As a database administrator, connected to any database of the server:
   ALTER ROLE <service>_owner NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD NULL;
   ALTER ROLE <service>_runtime LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
   CREATE ROLE <service>_migrator LOGIN IN ROLE <service>_owner;
   ALTER DATABASE <service> OWNER TO <service>_owner;
   REVOKE ALL ON DATABASE <service> FROM PUBLIC;
   GRANT CONNECT ON DATABASE <service> TO <service>_runtime;
   ```

2. Give the migration login a new secret in `psql`. `SHOW
   password_encryption` must give `scram-sha-256`. The `\password` command
   sends only the SCRAM verifier of the secret:

   ```psql
   SHOW password_encryption;
   \password <service>_migrator
   ```

3. As a database administrator, connected to the database `<service>`, run:

   ```sql
   -- As a database administrator, connected to the database <service>:
   ALTER TABLE public.stego_browser_sessions OWNER TO <service>_owner;
   ALTER SCHEMA public OWNER TO pg_database_owner;
   REVOKE ALL ON SCHEMA public FROM PUBLIC;
   GRANT USAGE ON SCHEMA public TO <service>_runtime;
   ```

4. Make sure that the layout has no other membership and no other grant. Each
   of these queries must give no row. Run them connected to the database
   `<service>`. For each row of the first three queries, run `REVOKE <role>
   FROM <member>`. For each row of the last query, run `REVOKE ALL ON DATABASE
   <service> FROM <grantee>`. The second and the third query are important
   after the move: a login that got the old LOGIN owner, such as a CI or DBA
   login, or a member of the migration login, can still take the owner role and
   read or drop the session table.

   The queries list only the memberships that give the privileges of the role
   (INHERIT or SET). On PostgreSQL 16 and later, an administrator that is not a
   superuser, such as the master user of a managed server (Amazon RDS, Cloud
   SQL, Azure), gets a membership WITH ADMIN OPTION only in each role that it
   makes. That membership cannot use the role, and the check accepts it. Do not
   revoke it: the administrator needs it to change the password of a login.

   ```sql
   -- The roles that the owner role and the runtime login are members of:
   SELECT g.rolname AS role, m.rolname AS member FROM pg_catalog.pg_auth_members a JOIN pg_catalog.pg_roles g ON g.oid = a.roleid JOIN pg_catalog.pg_roles m ON m.oid = a.member WHERE m.rolname IN ('<service>_owner', '<service>_runtime') AND (a.inherit_option OR a.set_option);
   -- The members of the owner role and the runtime login, other than the migration login:
   SELECT g.rolname AS role, m.rolname AS member FROM pg_catalog.pg_auth_members a JOIN pg_catalog.pg_roles g ON g.oid = a.roleid JOIN pg_catalog.pg_roles m ON m.oid = a.member WHERE g.rolname IN ('<service>_owner', '<service>_runtime') AND m.rolname <> '<service>_migrator' AND (a.inherit_option OR a.set_option);
   -- The members of the migration login, which can take the owner role through it:
   SELECT g.rolname AS role, m.rolname AS member FROM pg_catalog.pg_auth_members a JOIN pg_catalog.pg_roles g ON g.oid = a.roleid JOIN pg_catalog.pg_roles m ON m.oid = a.member WHERE g.rolname = '<service>_migrator' AND (a.inherit_option OR a.set_option);
   -- The grants on the database to a role that is not the owner role or the runtime login:
   SELECT a.grantee, a.privilege_type FROM pg_catalog.pg_database d CROSS JOIN pg_catalog.aclexplode(d.datacl) a WHERE d.datname = '<service>' AND a.grantee NOT IN (SELECT oid FROM pg_catalog.pg_roles WHERE rolname IN ('<service>_owner', '<service>_runtime'));
   ```

5. Change the key `url` of the Secret `<service>-database-owner` to the
   connection string of `<service>_migrator`, for example
   `postgres://<service>_migrator:<secret>@<host>:5432/<service>?sslmode=verify-full`.
   If your own controller made the session table with the old owner login,
   change it to use the migration login too.
6. Run the migration Job of the new release. It exits 0 when the layout is
   correct. The Job runs at each release, and a second run changes nothing.
7. Deploy the new release.

`PASSWORD NULL` removes the old password of the owner role, so a later
`ALTER ROLE ... LOGIN` cannot bring it back. The migration Job also refuses
an owner role with a member other than the migration login, a member of the
migration login, and a runtime login with a member, with the fault `owner` or
`login`. It counts only the memberships with INHERIT or SET, so an ADMIN-only
membership of the administrator is accepted.

When the Job still stops, its failure record names the fault class. See the
list of what the check needs in the README of the component
[browser-backend](../registry/components/browser-backend/README.md).

## Move the tables of stego to their own schema

**The service stops for a short time, and after the move no release before can
use the database: to go back, you restore a backup.**

Do this once for each database that a release before the schema `stego` made.
A new database needs no step.

Why: stego had its own tables, such as the tenant list, the members and the
audit log, in the schema `public` beside the tables of your entities. An entity
could not have the name of one of them. They are now in the schema `stego`
(ST-SUP-RP14-LC29), and `public` holds only your entities. See [The schemas of
the database](delivery.md#the-schemas-of-the-database).

Without this step the migration Job stops before it changes anything, also in
SpiceDB. Its failure record has the fault `runtime_schema.not_moved`, and the
line `migrate.step.refused` before it names each table. The new pods stay alive
and not ready, and the pods of the release before go on.

Generate the service again with this release, as the procedure says. Do not raise
the version of the runtime library alone: the code of an older generator refuses
the row that the move writes into the migration ledger.

The service must stop for the move, because the release before reads the tables
at their old place. The move itself copies no row, so it takes seconds, also for
a large database. Do the steps in this order:

1. Find the SQL of your own that names a table of stego in `public`, such as a
   report, a dashboard or a fill. Write the new schema there:
   `public.audit_event` becomes `stego.audit_event`. A login of your own also
   needs `GRANT USAGE ON SCHEMA stego TO <login>` after the move. Its grants on
   the tables stay.
   Do the same for a replication or a change stream that names the schema
   `public`.
2. Make a backup of the database, and make sure that you can restore it. See
   [Restore from a backup](operations.md#restore-from-a-backup).
3. Scale each Deployment of the service to zero, and wait until its pods are
   gone. A pooler between, such as PgBouncer, keeps its connections open: stop
   it too, or close the connections of the service in it.
4. Set `STEGO_MIGRATION_MOVE_TABLES` to `1` in the ConfigMap `<service>-config`,
   and run the migration Job of the new release. It writes the line
   `migrate.runtime_schema.moved` with the count of the tables. The Job moves all
   tables in one transaction, after it has checked the ledger, SpiceDB and the
   background jobs. When it fails before that line, no table has moved, and you
   can start the release before again. After that line, go forward only.
   The warning `migrate.runtime_schema.own_sql` names each function of your own
   whose text still has the old place.
5. Deploy the new release. You can take the setting away or keep it: on a
   database that is moved, it changes nothing.

To go back to the release before, restore the backup. The move leaves a row in
the migration ledger, `tables_in_stego`, by which the pods and the migration Job
of each release before refuse the moved database and change nothing in it. Do not
remove the row: such a release would make empty tables in `public` and use them.

The Job can refuse the move, with no change of the database:

| Fault | What it means | What to do |
|---|---|---|
| `runtime_schema.release_running` | A process of the service runs. | Do step 3 again. A pod that ended without a clean stop counts for three more report periods, which is less than a minute. |
| `runtime_schema.unknown_table` | A table or a view in `public` has the name of a table of stego. It is not one, and it is not the table of an entity. | Look who made it. Rename it or move it to another schema. |
| `runtime_schema.two_places` | A table is in `public` and in `stego`, such as after somebody restored a part of a backup. | Compare the rows, keep the table that the service uses, and remove the other one. |
| `runtime_schema.not_granted` | The owner role may not make a schema. | As the database administrator, run `GRANT CREATE ON DATABASE <database> TO <owner role>`. |
| `runtime_schema.foreign_owner` | A schema `stego` of another owner is there. | Give it to the owner role of the service, or remove it when it is empty. |

## Give the base path a version

Why: the base path of a service with HTTP routes now ends in `/v` and the number
of the major version of its API, such as `/api/orders/v1` (ST-DECL-INV129). With
the number, a later version has an address beside this one, and one program can
serve both. See [Versions of an API](api-versions.md). `stego validate` refuses
a `base_path` with no number, and gives the line to write.

The address of each route changes with it: `/api/orders/invoices` becomes
`/api/orders/v1/invoices`. The service does not serve the address with no number
any more. So keep it for your clients in the gateway:

1. In the gateway or the proxy before the service, rewrite the prefix
   `/api/orders/` to `/api/orders/v1/` for each path that does not start with
   `/api/orders/v1/`. In the Gateway API of Kubernetes, this is the filter
   `URLRewrite` with `ReplacePrefixMatch` in an HTTPRoute. Put the rule in at the
   same time as the new release.
2. Write the new `base_path`, run `stego apply`, and deploy the release.
3. Build each generated client, SDK and CLI again, and give each other client the
   new address. The links in the answers (`href`) have the new address already.
4. Give a browser service an `api_prefix` that its API has: `/api/orders` stays
   right for each version, and `/api/orders/v1` lets only version 1 through.
5. When no client uses the old address, take the rule out of the gateway.

Do the deploy at a quiet time. A client that sends a request again over the
deploy with the same `Idempotency-Key` gets a refusal, because the stored request
has another path. It then sends the request with a new key, after a read shows
that the first one had no effect.

## Remove STEGO_MODULE

Why: `stego init` writes the module path into `go.mod`, and each later command
reads it from there. The variable `STEGO_MODULE` has no effect.

1. Make sure that `go.mod` of the project names the module path that your
   imports use.
2. Remove `STEGO_MODULE` from your shell profile, your CI file and your build
   scripts, so that nobody thinks that it sets the module.

## Make the Secret of the Kafka client

Why: kafka-producer 3.3.0 and kafka-consumer 0.3.0 give the SCRAM password
file and the CA file of the brokers a secret source. The worker Deployment
mounts the Secret `<service>-kafka-client` with the Component `secret-files`.
Without the Secret, the worker pod does not start.

Do this before you deploy the release, for each service with
`kafka-producer` or `kafka-consumer`:

1. Make the Secret `<service>-kafka-client` with two keys:
   - `password`: the SCRAM-SHA-512 password of the Kafka user of the service.
   - `ca-crt`: the PEM certificate authorities of the brokers.

   For example, with kubectl:

   ```sh
   kubectl create secret generic -n <namespace> <service>-kafka-client \
     --from-file=password=<file of the password> --from-file=ca-crt=<file of the CA>
   ```

   Use your secret operator in production, as for the other Secrets.
2. Set `STEGO_KAFKA_SASL_MECHANISM=SCRAM-SHA-512` and `STEGO_KAFKA_USERNAME` in
   the ConfigMap `<service>-config`, if they are not there.
3. Run `stego env check`. It refuses an environment file that does not give
   this Secret.

A cluster that uses mutual TLS or OAUTHBEARER in place of SCRAM does not set a
password. See [Secrets as files](delivery.md#secrets-as-files) for the patch
of the overlay.

## Give the worker ServiceAccount its grants

Why: the worker Deployment runs as the ServiceAccount `<service>-worker`. A
grant that you made outside the base for the ServiceAccount `<service>` does
not apply to it.

Before you apply the first release whose base holds
`deploy/base/worker-service-account.yaml` (rest-crud 3.176.0, rpc-service
1.178.0), give `<service>-worker` each grant
that the worker needs:

- a workload identity annotation, such as `eks.amazonaws.com/role-arn` or
  `iam.gke.io/gcp-service-account`, and the trust policy of that cloud role,
  which names the ServiceAccount;
- the `imagePullSecrets` of the ServiceAccount, when your overlay puts them
  there;
- the Vault Kubernetes auth role, whose `bound_service_account_names` must
  name `<service>-worker`;
- on OpenShift, an SCC that you gave to `<service>` with `oc adm policy
  add-scc-to-user`. Give the worker only the SCCs that it needs. Do not copy a
  broad SCC that only the API needs;
- each RoleBinding or ClusterRoleBinding that your platform made for
  `<service>`.

If you do not, the worker pods start without the grant: they cannot pull the
image, or they cannot get their cloud or Vault credentials. See [Probes and
modes](delivery.md#probes-and-modes).

## Write the tests of your fills

Why: an older `stego fill create` wrote a test that expects the unfinished
fill to return `ErrNotImplemented`. When you write the fill and remove
`ErrNotImplemented`, the test does not compile. An older `stego test` did not
run these tests, so you did not see this. A newer `stego test` runs them, and
it records no evidence for a fill whose tests fail. Then `stego plan`,
`stego apply` and `stego build` refuse the fill.

`stego test` names this cause for each such fill:

```text
fill register-technician: no evidence recorded: its tests failed: ...; fill_test.go still expects ErrNotImplemented, ...
```

For each fill that it names:

1. Open `fills/<fill>/fill_test.go`. Remove the test that expects
   `ErrNotImplemented`.
2. Write the tests of what the fill does. Give the fill a handle of a test,
   or call the functions that the fill uses with the values of the test.
3. Run `stego test`. Then sign the fill again with `stego fill sign <fill>`.

A new `stego fill create` writes a test that passes while the fill is not
written. When you write the fill, the test fails with a message that tells you
to replace it. It does not stop the compile.

## Seal the secret fields of a release before runtime v0.135.0

Do this when your running release is before runtime v0.135.0
(postgres-adapter 6.13.0) and its declaration has a field with `sensitivity:
secret`. Do it in the first release with runtime v0.137.0 or later.

Why: a release before runtime v0.135.0 stored a secret field in clear, in a
column of its type, such as `character varying(128)`. A newer release stores
it sealed, in a `bytea` column. The database holds the rows in clear, so the
newer release must move them with a seal step (decision ST-DECL-Q44). Without
it, `stego compat --base` and `stego plan --base` refuse the release with the
fault `the head stores <Entity>.<field> sealed, which the base stores in
clear`, and its suggested change is a seal `with from: secret`. The check reads
the version of postgres-adapter in `.stego/state.yaml` of the base.

1. If the running release is before runtime v0.120.0 (postgres-adapter
   6.4.0), first deploy a release with runtime v0.120.0 or later and no new
   schema step. Its processes report themselves, which the seal needs: `stego
   compat` refuses the seal over an older release.
2. Make the Secret `<service>-secret-key-ring` before you deploy. See [The key
   ring](operations.md#the-key-ring). `stego env check` names it when it is
   not there.
3. Change each fill that reads or writes the secret field. Its Go type is
   `sealed.Secret` (package `github.com/910-software-solutions/stego/registry/runtime/sealed`):
   read its text with `v.ApiKey.Reveal()`, and make a value with
   `sealed.SecretOf(text)`. A `Secret` prints and logs as `[secret]` and
   encodes as JSON `null`, so a log line does not hold the value.
4. Declare a seal step with `from: secret` for each secret field, and keep the
   field as it is:

   ```yaml
   schema_changes:
     - {id: purse-api-key-seal, kind: seal, entity: Purse, field: api_key, from: secret}
   schema_history:
     - {change: purse-api-key-seal, phase: expand}
   ```

   The first migration `001_initial` stays the one of the running release.
   Run `stego compat --base <tag>` and `stego plan --base <tag>`: they accept
   the release.
5. Deploy the release. The migration Job adds the column `api_key_sealed`, and
   the release before goes on with the clear column while the Deployments
   roll. The new release writes both columns. The controller seals each row
   when no pod of the release before runs. See [Seal steps](schema-changes.md#seal-steps).
   You can go back to the release before in this phase: it reads the clear
   column, and the seal job checks each row again later. While a seal is open,
   do not go back past a release that reports itself (runtime v0.120.0 or
   later): an older release writes the clear column unseen.
6. In the next release, declare the contract step of each seal. Until then the
   clear column holds the secret, also in each backup that you take. Its migration
   refuses until the seal job completed a pass after the last pod of the
   release before stopped. Then it drops the clear column. After it, you cannot
   go back to a release before the expand step.

## Make the key ring of a service with a pii field

Do this before you deploy a release with runtime v0.138.0 or later, for a
service with a `pii` field and no `secret` field. A service with a `secret`
field has its key ring already.

Why: an answer of a command can hold a `pii` field, and the idempotency store
keeps each answer for the retention of its key, 24 hours by default. From
runtime v0.138.0 the store seals each answer with the key ring of the service
(ST-SUP-Q182 (b)). The api, worker and controller modes do not start without
it.

1. Make the Secret `<service>-secret-key-ring` with the key `key-ring`, as
   [The key ring](operations.md#the-key-ring) tells. Keep a copy of it in your
   secret store.
2. Run `stego env check`. It refuses an environment file that does not give
   this Secret.

A retry of an idempotency key that the release before stored, or that a
newer release stored when you go back, gets `idempotency-key-reused`; the
client sends it again with a new key.

## Remove the route of a stream query

Do this when `stego validate` gives the fault `query-stream-route`.

Why: a query whose `method` is a gRPC server stream is served over gRPC only
(ST-SUP-RC33-OC08). Its `route` was served by no handler: a request to it got
404 or 405. Checking now refuses the route, so the declaration says what the
service serves.

1. Remove the `route` of the stream query from `service.yaml`.
2. When an HTTP client must list the same rows, declare a second list query
   with a `route` and a unary `method`, or with no `method`, and its own fill.
   See [Declare a query](commands-queries-workers.md#a-get-query-and-a-list-query).
3. Run `stego validate` and `stego apply`.

## Use the new names of the query repositories

Do this in the first release at rest-crud 3.182.0 or rpc-service 1.184.0, or
in the release after it.

Why: the query contract named the repository of an entity with the plural
`<Entity>s`, such as `GetEntryEntrys` for the table `entries`. It now uses the
plural of the table names: `GetEntryEntries`, `ListBoxesBoxes`,
`ListCategoriesCategories`. The old name stays for one release as a function
marked `Deprecated` that calls the new one, so a fill still builds. Only an
entity whose name ends in `s`, `x`, `z`, `sh`, `ch`, or a consonant and `y`
has a new name.

1. In each query fill, replace each call of the old name with the new name.
   `staticcheck` (SA1019) and `gopls` name each call of a deprecated function.
2. Run `stego test` and `stego fill sign <fill>` for each fill that you
   changed.

## Check who may move a row out of its parent

Do this before you apply the first release whose note names the warning
`move-access`, for a service with authorization in which a reference of a row
can change, such as the folder of a document.

Why: an update, an upsert or a `Move` that changes or clears a reference of a
row now also decides the permission of that reference on the row that it named
before. Before, it decided only the row itself and the new parent. So a caller
with rights on the row alone could take it out of a parent on which the caller
had none, and could get rights on it from the new parent, such as its delete.
Such a write now answers 404 and changes nothing. A child entity, which has no
resource type of its own, had this rule before.

No code changes and no schema step is needed. Some writes that worked are now
refused, so check who makes them:

1. Run `stego validate` with the new release, before `stego apply`. It gives
   one warning `move-access` for each reference that a collection can change
   with a permission on the row alone. The warning refuses nothing, and it
   ends with `stego apply`. `stego apply` does not print it.
2. For each warning, choose one:
   - The callers who move such rows have the permission on both parents, or a
     caller who has not must not move them. Change nothing.
   - No write of a collection should move the row. Give the field
     `writable: create`.
   - A caller with no such right on the old parent must still move the row.
     Name in `references` a permission of the parent that this caller holds.
     A create decides the same permission, so do not name one that is too wide.
3. Search your fills for `.Move(`. The declaration does not tell which command
   moves a row, so no warning names them. For each one, make sure that its
   callers, or its worker, have the permission of the reference on the old
   parent too.
4. A fill that creates a parent, and a row under it, and then moves that row
   away in the same call, is refused: SpiceDB does not hold the relations of
   the new parent before the commit. Create the row under its last parent.

During a rolling release, the pods of the release before still decide the new
parent alone. The rule holds when the last of them stops.

## Give no parent where the repository takes none

Do this in the first release at rest-crud 3.206.0, rpc-service 1.206.0 or
browser-service 1.206.0.

Why: the runtime refused at run time each parent of a locked read, an update
that keeps its references and a delete of an entity with its own resource
type, and the command answered 500 (walkthrough 15). The generated repository
of such an entity now takes no parent for these calls, so the mistake fails
in `go build` and `stego test`. See [The repository of an
entity](fills.md#the-repository-of-an-entity).

1. Run `stego test`. Go names each call to change, such as `too many
   arguments in call to parcels.Update`.
2. Change each call that it names:
   - Remove the parent, or `nil`, from `GetForUpdate`, `GetForDelete`,
     `Delete` and an `Update` that keeps the references of the row.
   - Replace `Update` with `Move` for an update that changes a reference,
     and keep its parents: `parcels.Move(ctx, from, value, newShipment)`.
3. A fill that keeps the repository in a variable or a parameter of the type
   `*command.Repository[<Entity>]` uses the type `*commands.<Entity>Repo` or
   `*workers.<Entity>Repo` in its place.
4. Run `stego test` and `stego fill sign <fill>` for each fill that you
   changed.

A child entity, which has no resource type of its own, does not change: its
calls still take the loaded parent row.

## Move the settings of a subscription to kafka-consumer 0.5.0

Do this once, for a service with a subscription, before you deploy its first
release of archetypes 3.248.0 or 1.248.0 (`kafka-consumer` 0.5.0).

Why: `kafka-consumer` 0.3.0 read one subscription with fixed names. From 0.5.0,
a service has up to 8 subscriptions, and each takes its settings by its name.
The worker mode of 0.5.0 does not start while the environment gives a value to
a fixed name, so no value is ignored in silence. The default consumer group is
`<service>.<subscription>`, as before, so the group keeps its offsets and the
inbox does not read the topic again.

1. Find `<S>`: the name of the subscription in capital letters with `_` in
   place of `-`, such as `ORDER_CHANGES` for `order-changes`.
2. In each environment file and overlay, rename each variable:

   | 0.3.0 | 0.5.0 |
   |---|---|
   | `STEGO_KAFKA_CONSUMER_TOPIC` | `STEGO_KAFKA_CONSUMER_<S>_TOPIC` |
   | `STEGO_KAFKA_CONSUMER_TOPIC_FILE` | `STEGO_KAFKA_CONSUMER_<S>_TOPIC_FILE` |
   | `STEGO_KAFKA_CONSUMER_GROUP` | `STEGO_KAFKA_CONSUMER_<S>_GROUP` |
   | `STEGO_KAFKA_CONSUMER_GROUP_FILE` | `STEGO_KAFKA_CONSUMER_<S>_GROUP_FILE` |
   | `STEGO_KAFKA_CONSUMER_ACCEPT_INFINITE_RETENTION` | `STEGO_KAFKA_CONSUMER_<S>_ACCEPT_INFINITE_RETENTION` |

3. The topic need `<service>-subscription` of the platform requirements is now
   `<service>-sub-<subscription>`. Give it the same topic and the same ACLs.
4. Run `stego env check` on each environment file. It names the topic of each
   subscription that has no value. A fixed name of 0.3.0 is in the list of the
   variables that the service does not read.

If you deploy with a fixed name, the worker Deployment does not start. Its
failure record names the variable in the stage, such as
`service.start.setting.kafka-consumer.STEGO_KAFKA_CONSUMER_TOPIC`, and no
value. The api Deployment continues to serve.

## Add a subscription to a running service

A release that adds a subscription, a `kafka-consumer` with a consuming
worker, starts a new consumer group. The group reads the topic from its
first record that Kafka still holds. Thus the worker gets the backlog of the
topic at its first start.

The worker acts with its own service account. Its grant in each tenant is a
tuple that the controller writes. The controller of the new release writes
the tuples only when it holds the controller lease and its release is the
release of the last migration Job. In a rolling update, the pod of the release
before holds the lease until it stops. Thus the new worker can run before its
tuple is in SpiceDB.

- From runtime v0.134.0: the worker checks its tuple before each run. While
  the tuple is not there, the message stays pending with the failure code
  `worker-tuple-missing`, and the runtime does not count it toward poison.
  The backlog is applied when the controller of the new release has written
  the tuples. Do steps 1 to 3 below. Steps 4 to 7 are not necessary.
- Before runtime v0.134.0: each such run is refused, and after 5 refused runs
  in a row the worker parks the message. This takes a few seconds. A parked
  message holds back each later event of the same source row. No event is
  lost. Do all the steps below.

Do these steps:

1. Give the Kafka user of the service the ACLs of the subscription (see
   [Access to the topic](subscriptions.md#access-to-the-topic)), and set the
   topic of the new subscription, `STEGO_KAFKA_CONSUMER_<S>_TOPIC` (see
   [Subscriptions](subscriptions.md)). The other subscriptions keep their
   settings and their groups.

   In `authz/schema.zed`, give the type `tenant` the relation of the new
   consuming worker, with its name in snake case, and point the permission
   that its command checks at it, such as:

   ```text
   definition tenant {
   	relation worker_record_payment: service_account
   }

   definition payment {
   	relation tenant: tenant
   	permission record = tenant->worker_record_payment
   }
   ```

   Else `stego validate` refuses the declaration, and names the missing
   relation `worker_<name>` of the type `tenant` (ST-SUP-RC35-OC13). See
   [Worker grants in each tenant](workers.md).
2. Choose where the group starts. To apply the backlog, do nothing. To skip
   the backlog, set the offsets of the group to the end of the topic before the
   first start:

   ```sh
   kafka-consumer-groups.sh --bootstrap-server <broker> --command-config <client properties> \
     --group <service>.<subscription> --topic <source topic> --reset-offsets --to-latest --execute
   ```

3. Deploy the release.
4. Before runtime v0.134.0 only: wait until the worker applies a new event of the source, or 2 minutes after
   the last pod of the release before stopped. Then the controller of the new
   release holds the lease, and it wrote the tuples.
5. In each tenant, list the parked messages of the destination of the
   subscription. The destination has the name of the subscription. Do not put
   the token on the command line, where `ps` and the shell history show it.
   Write the header into a file that only you can read (curl 7.55 or later):

   ```sh
   (umask 077; printf 'Authorization: Bearer %s\nStego-Tenant: %s\n' "$(cat <file of the token>)" "$TENANT" > auth-header)
   curl -sS -H @auth-header "https://<host><base path>/stego/outbox/<subscription>/parked"
   ```

6. Send each parked message again, then remove the header file:

   ```sh
   curl -sS -H @auth-header "https://<host><base path>/stego/outbox/<subscription>/parked" |
     jq -r '.items[].id' | while read -r id; do
       curl -sS -X POST -H @auth-header -H 'Content-Type: application/json' \
         -d '{"resolution": "not_acted"}' "https://<host><base path>/stego/outbox/<subscription>/parked/$id:resolve"
     done
   shred -u auth-header
   ```

   Do this again while the list has a `next` cursor. The caller needs the
   permission `resolve` on `outbox_destination:<subscription>` in the tenant
   (see [See and resolve the parked
   messages](commands-queries-workers.md#see-and-resolve-the-parked-messages)).
7. List the parked messages again. A message that parks again has another
   cause, such as a row that the fill needs and that does not exist. Correct
   the cause, then send it again.

From runtime v0.134.0, look at the parked list once after the first start
all the same: a message that parks has another cause, such as a row that the
fill needs and that does not exist.

## Resolve the parked messages of the destination authz

The messages of the destination `authz` are the relationship writes of the
rows: the relay writes them to SpiceDB. In a rolling update, the worker of the
release before and the worker of the new release run at the same time, and
both take the messages of the outbox.

A release can add a relation to `authz/schema.zed`, such as `relation tenant:
tenant` on `payout` with `permission edit = owner + tenant->approver`. The
migration Job writes the new schema to SpiceDB before the rollout. Then the
pods of the new release write the tuples of the new relation for each row
that they make. The rows that are there, and the rows that the pods of the
release before make, get the tuple only from a relate step (see [Give the rows
that are there a new relation](#give-the-rows-that-are-there-a-new-relation)).

- From runtime v0.189.0, the relay of the release before does not write a
  tuple of a relation that its release does not know. It leaves the message in
  pending, with the failure code `authz-relation-unknown` and no attempt
  counted, and the relay of the new release writes it. A message that no relay
  writes within one hour is parked. The line `outbox.parked` then has the cause
  `not_understood`. The relay of the release before also leaves a payload of a
  newer runtime (`authz-payload-newer`) and the delete of a retired tenant of a
  new resource type (`authz-type-unknown`). The first hold of such a message
  writes the WARN line `outbox.not_understood`, with the destination and the
  failure code, at most one line a minute for each destination. The bound of
  the destination `authz` is one hour, and no setting changes it: a held
  tuple is a write or a revocation that SpiceDB does not have yet.

  Alert on the metric `outbox.not_understood` of the destination `authz`
  when it grows for more than 10 minutes, such as with the PromQL rule
  `increase(outbox_not_understood_total{destination="authz"}[10m]) > 0` for
  10 minutes. A rollout takes minutes, so a longer growth tells that no
  worker of the new release runs, such as in a paused rollout. Finish the
  rollout, or roll forward, before the hour of the bound ends.
- Before runtime v0.189.0, the relay of the release before parks such a
  message at once, with the failure code `delivery-refused-permanent`. A row
  that the new release made during the rollout then has no tuple of the new
  relation, and a check that needs it gives 404. Thus, when you upgrade from a
  release before runtime v0.189.0 with such a release, do the steps below after
  the rollout. To prevent the parks, scale the Deployment `<service>-worker`
  of the release before to 0 before the rollout, and accept that the messages
  wait until the new worker starts.

Do these steps in each tenant, after the last pod of the release before
stopped:

1. Give the operator the permission `resolve` on the destination `authz` in
   the tenant: the relation `operator` on `outbox_destination`, with the
   tenant-qualified ID of `authz`. For the tenant `acme` and the user `ops` of
   the issuer `https://idp.example.test`:

   ```bash
   b64() { printf %s "$1" | base64 | tr '+/' '-_' | tr -d '=\n'; }
   zed relationship create "outbox_destination:$(b64 acme)/$(b64 authz)" operator "user:$(b64 https://idp.example.test)|$(b64 ops)"
   ```

   SpiceDB can take up to its quantization interval to use the grant (see
   [Operations](operations.md)). The schema must declare `outbox_destination`
   with the relation `operator` (see [See and resolve the parked
   messages](commands-queries-workers.md#see-and-resolve-the-parked-messages)).
2. Write the header file of the token of the operator, as in step 5 of [Add a
   subscription to a running service](#add-a-subscription-to-a-running-service),
   and list the parked messages of `authz`:

   ```sh
   curl -sS -H @auth-header "https://<host><base path>/stego/outbox/authz/parked"
   ```

   Each message has the failure code. A message of a new relation has
   `delivery-refused-permanent` before runtime v0.189.0, and
   `authz-relation-unknown` from runtime v0.189.0.
3. Send each parked message again with `not_acted`, then remove the header
   file. Do not use `discarded`: a discarded message of `authz` is a
   relationship change that SpiceDB never gets. The destination `authz` refuses
   `acted`.

   ```sh
   curl -sS -H @auth-header "https://<host><base path>/stego/outbox/authz/parked" |
     jq -r '.items[].id' | while read -r id; do
       curl -sS -X POST -H @auth-header -H 'Content-Type: application/json' \
         -d '{"resolution": "not_acted"}' "https://<host><base path>/stego/outbox/authz/parked/$id:resolve"
     done
   shred -u auth-header
   ```

   Do this again while the list has a `next` cursor.
4. List the parked messages again. The relay of the new release writes each
   message that you sent again. A message that parks again has another cause,
   such as a relation that `authz/schema.zed` of the release does not hold.
   Correct the cause, then send it again.
5. Remove the grant of step 1 with `zed relationship delete` and the same
   three arguments, unless the operator keeps it.

## Give the rows that are there a new relation

A release that adds a relation that the runtime writes for each row, such as
`relation tenant: tenant` on `payout`, writes its tuple only for the rows
that its pods make. The rows that were there before the release, and the rows
that the pods of the release before make during the rollout, have no tuple
of the new relation. A check through it, such as `tenant->approver`, gives 404
on those rows, also after the release before stopped (walkthrough 24, P2-R2).
The steps of the section above do not change this: they send again only the
messages that a relay parked.

From runtime v0.192.0 (rest-crud 3.258.0), declare a relate step in the
release that adds the relation (see [Relate steps](schema-changes.md#relate-steps)):

```yaml
schema_changes:
  - {id: payout-tenant-relate, kind: relate, entity: Payout, relation: tenant}
schema_history:
  - {change: payout-tenant-relate, phase: expand}
```

From rest-crud 3.260.0, `stego compat` and `stego plan` refuse a release
that adds such a relation to an entity of the base with no relate step. The
fault names the entity and the relation, and suggests the relate step at
expand. The check reads the schema of the base at its commit: the schema file
that the base declaration names must be in the service folder of the base.

A relate of a field or a reference, such as the relation `approver` from the
field `approver`, grants access from the values that the rows hold now, which
the release before wrote under its own rules. Before the release, check those
values and correct each one that must not grant the relation; `stego
validate` warns of each such relate. A relationship whose subject is a field
needs a create that decides a permission: generation refuses it on an entity
with a public create, also under a parent. See [Relate a
field](schema-changes.md#relate-a-field) for the forms that you can use.

Then do the procedure as for each release:

1. Run `stego apply` and commit. The release gets the migration
   `step_<position>_payout-tenant-relate_expand`, which changes no table.
2. Roll out the release. The migration Job makes the checkpoint and the lease
   of the relate job. The controller of the new release waits while a pod of
   the release before runs, and logs `command.relate.pass` with `waits`
   `true`.
3. After the last pod of the release before stops, the next run of the
   relate job, at most 10 minutes later, stages the tuple of each row in each
   tenant through the authz outbox, and the relay writes it. The line
   `command.relate.pass` then has `completed` `true`, `checked` the rows read
   and `related` the tuples staged.
4. Check a row that the release before made: the check through the new
   relation now passes.

A release before runtime v0.192.0 that added a relation left its rows with no
tuple. To give them the tuple, declare a relate step of that relation in your
next release: the relate job reads each row that is there, and a tuple that
is there does not change.

### The tuple of the tenant and its service

A relate step gives the rows a tuple. It does not give a tenant the tuple
`tenant:<tenant>#service@<resource type>:<tenant>/<service>`, which a
Provision writes when the schema declares the relation `service` of the type
`tenant`, such as:

```zed
definition tenant {
  relation service: service
  permission audit = service->admin
}
```

A release that adds that relation, or the first `definition tenant` with it,
thus left each tenant that was there before with no such tuple. A check
through `tenant->service`, such as `permission view = tenant->audit` on a row
of the tenant, gave 404 in each such tenant, also after its relate step
completed; a tenant provisioned on the new release got the tuple (walkthrough
29, RELATE-TSVC).

From runtime v0.207.0 the job `worker-tuples` of the controller also gives
each active tenant the service tuple that SpiceDB does not hold (decision
ST-SUP-Q220 (a)). It runs when the controller of the release starts, after
the migration Job of the release wrote the release identity row, and then
once an hour. It stages the tuple through the authz outbox with one audit row
`reconcile-worker-tuples` in the tenant, and writes nothing for a tenant that
holds it, or for a retired tenant. You need no step and no relate change for
it:

1. Roll out the release that adds the relation, with its relate step for the
   rows, as above.
2. When the controller of the new release holds the controller lease, the
   job `worker-tuples` stages the service tuple of each active tenant. A
   service with many tenants takes one SpiceDB read for each tenant.
3. Check a row of a tenant that was there before the release: the check
   through `tenant->service` now passes.

A release with a runtime before v0.207.0 gives these tenants no service
tuple. Move to runtime v0.207.0 or later: its first run of the job gives each
active tenant the tuple, also for a relation that an earlier release added.

Do not retire a tenant during the rollout of the release that adds the
relation. Wait until the last pod of the release before stopped. In the
rollout, the controller of the new release can stage the service tuple of a
tenant, and then a pod of the release before can retire that tenant. That pod
does not know the relation `service`, so its Retire does not delete the
tuple, and the tuple stays in SpiceDB after the retire (security review of PR
#20, L2). No request reads it: the gate refuses each request of a retired
tenant, a retired tenant ID is not provisioned again, and the Retire deletes
the tuples of the rows of the tenant. It is the same window as the worker
tuples of a rollout (see [Add a subscription to a running
service](#add-a-subscription-to-a-running-service)).

If you retired a tenant during such a rollout, remove its service tuple. Read
it with the ID of the tenant resource (see [Rows with no parent, and who reads
them](fills.md#rows-with-no-parent-and-who-reads-them)), then delete each relationship that the read shows:

```bash
b64() { printf %s "$1" | base64 | tr '+/' '-_' | tr -d '=\n'; }
t=$(b64 <tenant>)
zed relationship read "tenant:$t/$t" service
zed relationship delete "tenant:$t/$t" service <subject that the read shows>
```

The audit of the service does not see this delete. Record it, who did it and
why, in your own change log.

### A seal open across the move to runtime v0.207.0

Move the runtime and the generated code together: take rest-crud 3.276.0, or
rpc-service or browser-service 1.276.0, and run `stego apply` and `stego deps`.
A service on runtime v0.207.0 or later whose code a postgres-adapter before
6.33.0 generated keeps a row with the zero UUID in clear: its seal job never
reads that row, so each run of the job logs `command.seal.clear_left` with
`first_null` `false` and starts the seal pass again, and the contract step
refuses, until you build the release with postgres-adapter 6.33.0 and deploy
it (see [The contract step of a seal](schema-changes.md#the-contract-step-of-a-seal)).

## Move a postgres-client fill to the runtime library

Do this action only when a fill or other code of the service imports the
generated package of postgres-client, `<module>/out/postgres` (or the folder
that `component_namespaces` gives the component).

1. Change each import of `<module>/out/postgres` to
   `github.com/910-software-solutions/stego/registry/runtime/pgconn/pgclient`.
   `ReadRow`, `ValidateDialAddress`, `Options`, `Error`, `ErrNoRows`, the
   database lifecycle (`EnsureDatabase`, `DeleteDatabase`,
   `DatabaseServerIdentity`, `PrepareDatabaseCredentials`,
   `WithDatabaseOwner`, `DatabaseNames`, `NewDatabasePassword`), their types,
   errors and limits keep their names and signatures. The package name is
   `pgclient`, so change the qualifier too, or import it with the name
   `postgres`. The service already requires the runtime library at the pin of
   its archetype.
2. When the service declares otel-tracing, keep the telemetry of each
   operation: give each `Options` to `Traced` of the generated package, such
   as `postgres.Traced(pgclient.Options{Host: host, ...})`, where `postgres`
   is `<module>/out/postgres`. `Traced` sets `Options.Trace` to the
   `TracePostgresOperation` of the service's tracing package. An `Options`
   with no `Trace` emits no signal, as a client with no otel-tracing peer did
   before.
3. Give `ReadRow` only supported scan destinations: a non-nil pointer to
   `bool`, `int`, `int16`, `int32`, `int64`, `uint`, `uint16`, `uint32`,
   `uint64`, `float32`, `float64`, `string`, `[]byte`, `time.Time` or `any`,
   or a `sql.Scanner` such as `*sql.NullString`. Any other destination, also a
   named pointer type such as `type P *int`, is now refused before the
   connection: convert it to one of these types, or scan into `any` and
   convert after the read.
4. Run `stego apply`. The generated `out/postgres` keeps only `telemetry.go`
   with otel-tracing, and goes away with no peer.

## Move a keycloak-provider fill to the runtime library

Do this action only when a fill or other code of the service imports the
generated package of keycloak-provider, `<module>/out/keycloak` (or the folder
that `component_namespaces` gives the component).

1. Keep the call of the generated `New`: `keycloak.New(keycloak.Options{...})`
   with `keycloak` as `<module>/out/keycloak` takes the same `Options` fields
   (`ServerURL`, `Realm`, `ClientID`, `SecretFile`, `CAFile`). It now returns
   a `*Client` of the runtime package.
2. Import `github.com/910-software-solutions/stego/registry/runtime/keycloak`
   in each file that names any other name of the provider, with a name of its
   own, such as `kc`, because the generated package has the name `keycloak`
   too. Change each such name to that qualifier: `keycloak.Client` becomes
   `kc.Client`, and so do `ClientBinding`, `ClientRepresentation`,
   `ClientIdentity`, `Page`, `Secret`, every `...Policy`, every lifecycle type
   and its `New...Lifecycle`, every `Err...` and every limit (`MaxPageSize`,
   `OperationTimeout`, ...). Their names and signatures do not change. Keep
   `keycloak.<Kind>ClientIdentity`, `keycloak.<Kind>ClientBinding` and
   `keycloak.<Kind>AudienceBinding` of `managed_clients` on the generated
   package; they return the runtime package's types.
3. If a managed-client kind of the service declares an id named `keycloak`,
   rename it in the `managed_clients` setting and in the calls of its helpers:
   the component refuses it now.
4. Run `stego apply`. The generated `out/keycloak` keeps only `client.go` and,
   with `managed_clients`, `managed_clients.go`; the other files go away. The
   service already requires the runtime library at the pin of its archetype.

## Move namespace allocation to its component

Do this action only when `service.yaml` sets `allocation_roles`,
`allocation_profiles` or `namespace_allocator` under `kubernetes-service`.

1. Move `allocation_roles` and `allocation_profiles` from the
   `kubernetes-service` settings to the settings of `namespace-allocation`,
   with no change.
2. Remove `namespace_allocator: true` from the worker that allocates. Set
   `allocator` under `namespace-allocation` to the name of that worker.
3. Bind the component and accept it while it is alpha:

   ```yaml
   experimental_acceptances:
     - {component: namespace-allocation, accepted_until: 2027-06-30, reason: <why the service hands out namespaces>}
   overrides:
     namespace-allocator: namespace-allocation
     namespace-allocation:
       allocator: <worker>
       allocation_roles: [...]
       allocation_profiles: [...]
   ```

4. Change each import of `<module>/out/deploy/allocation` to
   `<module>/out/allocation`. The package name stays `allocation`.
5. Run `stego apply`. The manifests of the allocator worker and the admission
   policies do not change.

## Move an http-application fill to the runtime library

**Breaking.** Do this action only when a factory, a fill or other code of the
service imports `<module>/out/application/transport` or
`<module>/out/application/client` (or the folder that `component_namespaces`
gives http-application).

1. Change the import `<module>/out/application/transport` to
   `transport "github.com/910-software-solutions/stego/registry/runtime/httptransport"`.
   Keep the qualifier `transport`: `Endpoint`, `ReplyEndpoint`, `Reply`,
   `NoContent`, `ParseOrderBy`, `FieldProjector` and the other names do not
   change, except `JSONBody`.
2. Change each `transport.JSONBody[T]` to `body.JSONBody[T]`, with the import
   `<module>/out/application/body`, which http-application emits. It accepts
   and refuses the same bodies; a refusal is still `transport.ErrRequest`.
3. Change the import `<module>/out/application/client` to
   `client "github.com/910-software-solutions/stego/registry/runtime/httpclient"`.
   Keep the qualifier `client`: `New`, `Options`, `Client`, `Response`,
   `ReadPrivateFile`, `ErrTransport`, `ErrDeadline`, `ErrUntrusted` and the
   limits do not change.
4. If the service has otel-tracing and the client must report its client
   signals, as the generated client did, add
   `Trace: tracing.TraceClientHTTP` to each `client.Options`, with `tracing`
   as `github.com/910-software-solutions/stego/registry/runtime/tracing`.
5. If a call sends the `Idempotency-Key` header, add
   `IdempotencyKey: client.KeyAllowed` to its `client.Options` (or
   `client.KeyWritesOnly` to send it only on a POST and a PATCH). Without it,
   the client refuses the header, as the generated client of http-application
   did.
6. Run `stego apply`. The folders `out/application/transport` and
   `out/application/client` go away. The service
   already requires the runtime library at the pin of its archetype.
7. Run `go build ./...` and `stego test`.

## Move a kubernetes-client fill to the runtime library

**Breaking.** Do this action only when a fill or other code of the service
imports `<module>/out/kubernetes` (or the folder that `component_namespaces`
gives kubernetes-client).

1. Change the import `<module>/out/kubernetes` to
   `kubernetes "github.com/910-software-solutions/stego/registry/runtime/kubernetes"`.
   Keep the qualifier: `New`, `Options`, `Client`, `Object` and the other names
   do not change.
2. If the service has otel-tracing and the client must report its client
   signals, as the generated client did, add
   `Trace: tracing.TraceClientHTTP` to `kubernetes.Options`, with `tracing` as
   `github.com/910-software-solutions/stego/registry/runtime/tracing`.
3. Run `stego apply`. The folder `out/kubernetes` goes away. The service
   already requires the runtime library at the pin of its archetype.
4. Run `go build ./...` and `stego test`.

## Move a controller fill to the runtime library

Do this action only when a fill, a worker or other code of the service imports
the generated controller package `<module>/out/controller` (or the folder that
`component_namespaces` gives the controller component).

1. Change each import of `<module>/out/controller` that uses `Run`,
   `RunKeyed`, `RunKeyedWithResult`, `RunKeyedWatch`, `RunKeyedWatches`,
   `RunSweep`, `Scan`, `ScanFrom`, `ScanStream`, `ScanCycle`,
   `ScanCycleParallel`, `ScanCheckpointed`, `RunObservation`,
   `SequenceCursorSources`, `Metrics`, `QueueMetrics`, the state journal,
   state protection or any of their types and errors to
   `github.com/910-software-solutions/stego/registry/runtime/controller`. The
   names and signatures do not change, and the package name stays
   `controller`. The service already requires the runtime library at the pin
   of its archetype.
2. A kubernetes-service worker function stays
   `func(context.Context, *controller.Metrics) error`, with `controller` now
   the package of step 1. The kubernetes-service generator refuses a worker
   function that takes `*Metrics` of the generated package.
3. Keep the calls of `Main` and `Monitor` on the generated package: they stay
   there, because they hold the service name and, with otel-tracing, the
   recorder of the service's telemetry.
4. Call controller code from inside the callback of the generated `Main`.
   `Monitor` alone sets neither the recorder nor the reconnect drain. Code
   that calls `registry/runtime/controller` without the
   generated `Main`, such as a hand-written `main`, records no controller
   telemetry, and its keyed watches run the keys already queued during the
   reconnect delay. To keep the behaviour of the generated controller there,
   call `controller.UseReconnectDrain(false)` once before any work, as the
   generated `Main` does.
5. Run `stego apply`. The rendered manifests do not change.

## Move an otel-tracing fill to the runtime library

Do this action only when a fill or other code of the service imports the
generated tracing package `<module>/out/tracing` (or the folder that
`component_namespaces` gives the otel-tracing component).

1. Change each import of `<module>/out/tracing` that uses `Runtime`,
   `NewRuntime`, `TraceClientHTTP`, `TraceClientRPC`, `TraceDatabase`,
   `TracePostgresOperation`, `TraceAuthKeyRefresh`, `TraceStartup`,
   `StartupStage`, `ObserveHTTP`, `RelayBrowserTelemetry`, `BrowserSettings`,
   `ExportEnvironment`, `ControllerTelemetry`, `OutboxTelemetry` or any of
   their types, errors and limits to
   `github.com/910-software-solutions/stego/registry/runtime/tracing`. The
   names do not change, and the package name stays `tracing`. The service
   already requires the runtime library at the pin of its archetype.
2. Give each call of `NewRuntime` and `NewTracingRuntime` of the runtime
   package the declared service name as its first argument, such as
   `tracing.NewRuntime("orders-api")`. To keep the name in one place, use the
   constant `Service` of the generated package, or call `NewTracingRuntime`
   of the generated package, which passes it. A name that is empty, longer
   than 128 bytes or holds a byte other than a letter, a digit, `.`, `_` or
   `-` is refused. `OTEL_SERVICE_NAME`, when it has a value, still names the
   service in the telemetry.
3. Run `stego apply`. The generated `out/tracing` keeps only `runtime.go`.
   The signals, the local lines and the settings do not change.

## Move a kubernetes-service fill to the runtime library

Do this action only when code of the service imports the generated deploy
package `<module>/out/deploy`, or adds a file to that folder.

1. Keep the calls of `Render`, `Resources` and `RenderCommand` and the names
   `Options`, `EndpointBinding`, `Resource` and `ConfigurationAnnotation` of
   `<module>/out/deploy`. They stay in the generated package, with the same
   signatures, as calls and aliases of
   `github.com/910-software-solutions/stego/registry/runtime/deploy`.
2. Remove each call of an unexported step of the renderer from a file in
   `out/deploy`, such as `withConfigurationDigest`, `selectDeploymentScope`
   or `labelResources`, and each read of its `manifests`: they are not in the
   generated package now. Call `Render` with the `Options` that select the
   same step: `ConfigurationDigest`, `Scope`, `OwnerLabels`,
   `ImagePullSecrets` or `ExistingServiceAccount`.
3. To render outside the generated package, call `Render` of the generated
   package. Do not make a `deploy.Manifests` of your own: the generated
   package names the declared workloads, and the runtime package refuses a
   worker or an RPC process that its `Manifests` do not name as an unknown
   workload.
4. Run `stego apply`. The generated `out/deploy/resources.go` holds only the
   embedded manifest templates and the names of the declared workloads. The
   rendered manifests do not change. The service already requires the
   runtime library at the pin of its archetype.

## Move a grpc fill to the runtime library

**Breaking.** Do this action only when a factory, a fill or other code of the
service imports `<module>/out/grpcapi/transport`, or calls
`RequireStreamHeaders` of `<module>/out/grpcapi/client` (or of the folder that
`component_namespaces` gives grpc-application or grpc-processes).

1. Change the import `<module>/out/grpcapi/transport` to
   `transport "github.com/910-software-solutions/stego/registry/runtime/grpc/transport"`.
   Keep the qualifier `transport`: `PrepareRegistrar`, `OnClose`,
   `ResourceVersion`, `SetResourceVersion`, `RetainedResourceRead`,
   `SetResourceState`, `SetCleanupObservations`, `Timestamp`,
   `OptionalTimestamp` and the limits do not change.
2. Change each call `client.RequireStreamHeaders(stream, client.StreamHeader{...})`
   of `<module>/out/grpcapi/client` to
   `transport.RequireStreamHeaders(stream, transport.StreamHeader{...})`, and
   each `client.ErrStreamContract` to `transport.ErrStreamContract`, with the
   import of step 1. Keep the import of `out/grpcapi/client` for its other
   names, such as `New`.
3. Keep the import of `<module>/out/grpcapi/process`: `Application`, `Open`,
   `Identity`, `IdentityFromContext` and `Main` do not change.
4. Run `stego apply`. The folder `out/grpcapi/transport` and the files
   `out/grpcapi/client/stream_headers.go` and `out/grpcapi/process/health.go`
   go away. The service already requires the runtime library at the pin of
   its archetype.
5. Run `go build ./...` and `stego test`.

## Move a cli-application factory to the runtime library

**Breaking.** Do this action only when the declaration gives cli-application a
`factory_package`, or when other code of the service imports
`<module>/out/cli/command`, `<module>/out/cli/client` or
`<module>/out/cli/buildidentity` (or the folders that `component_namespaces`
gives cli-application).

1. Change the import `<module>/out/cli/command` to
   `command "github.com/910-software-solutions/stego/registry/runtime/cli"`.
   Keep the qualifier `command`: `Application`, `Command`, `Field`,
   `PathParameter`, `ApplyResource`, `Run` and `IdempotentWritesFrom` do not
   change.
2. Change the import `<module>/out/cli/buildidentity` to
   `buildidentity "github.com/910-software-solutions/stego/registry/runtime/buildidentity"`.
   `Record` and `Current` do not change.
3. Change the import `<module>/out/cli/client` to
   `client "github.com/910-software-solutions/stego/registry/runtime/httpclient"`,
   and give each `client.Options` `RefuseLinks: true` and
   `IdempotencyKey: client.KeyWritesOnly`, the policy of the CLI client.
4. If code of the service calls `command.Run` to run the CLI itself, and needs
   the compiler build in the version command or the client signals, call
   `command.RunWith` with `command.Options{CompilerBuild: ..., Trace: ...}`
   as the generated `cmd/main.go` does.
5. Run `stego apply`. The folders `out/cli/command`, `out/cli/client` and
   `out/cli/buildidentity` go away. The service already requires the runtime
   library at the pin of its archetype.
6. Run `go build ./...` and `stego test`.

## Move a jwt-auth or rh-sso-auth fill to the runtime library

**Breaking.** Do this action only when a factory, a fill or other code of the
service names a type or a function of `<module>/internal/auth` (or the folder
that `component_namespaces` gives jwt-auth or rh-sso-auth) other than
`NewAuthMiddleware`, `NewVerifierFromEnvironment`, `NewJWTHandler`,
`NewJWTHandlerWithContext` and `NewJWTHandlerWithTelemetry`.

1. Add the import
   `jwtauth "github.com/910-software-solutions/stego/registry/runtime/jwtauth"`.
2. Change each `auth.<Name>` of these names to `jwtauth.<Name>`:
   `Identity`, `IdentityFromContext`, `Config`, `NewVerifier`, `Verifier`,
   `ErrKeyID`, `Grant`, `GrantPolicy`, `NewGrantPolicy`, `ParseGrantPolicy`,
   `VerifyWithJWKS`, `JWKSConfig`, `JWKSVerifier`, `NewJWKSVerifier`,
   `JWTHandler`, `Payload`, `GetAuthPayload`, `GetAuthPayloadFromContext`,
   `TokenFromContext`, `GetUsernameFromContext` and `SetUsernameContext`.
   Their fields, methods and signatures do not change. Keep the calls of
   `auth.NewAuthMiddleware()`, `auth.NewVerifierFromEnvironment()` and
   `auth.NewJWTHandler...`: the emitted package keeps them, and they give
   the runtime package's `*jwtauth.Verifier` and `*jwtauth.JWTHandler`.
3. If the service has an http-application factory, change the parameter of
   its `New` from `*auth.Verifier` to `*jwtauth.Verifier`.
4. If code makes its own verifier with `jwtauth.NewVerifier` and serves its
   `Middleware`, and the service declares a `header` other than
   `Authorization` or has a problem type base, give the `Config` the same
   `Header`, `ErrorType` and `ErrorCode` as `NewVerifierFromEnvironment`
   gives. With none, the middleware reads `Authorization`, answers with the
   problem type `about:blank` and an empty `code`, and refuses what it refused
   before.
5. If code makes its own key source with `jwtauth.NewJWKSVerifier`, the
   service has otel-tracing, and the key source must report its key refresh
   signals as the emitted one did, add `Trace: tracing.TraceAuthKeyRefresh`
   to its `JWKSConfig`, with `tracing` as
   `github.com/910-software-solutions/stego/registry/runtime/tracing`.
6. If a fill imports `github.com/golang-jwt/jwt/v5` itself, such as to read
   the `*jwt.Token` of `TokenFromContext`, keep that requirement in `go.mod`:
   the emitted code no longer requires it, and the runtime library requires
   v5.3.1.
7. Run `stego apply`. The files `grants.go`, `jwks.go`, `key_source.go`,
   `telemetry.go` and `context.go` of `internal/auth` go away. The service
   already requires the runtime library at the pin of its archetype.
8. Run `go build ./...` and `stego test`.

## Move an https-destination fill to the runtime library

**Breaking.** Do this action only when a fill or other code of the service
names `New`, `Options`, `Client`, `Response`, `ErrNotSent`, `ErrRedirect` or
`MaxPartnerResponseBytes` of the package that https-destination emits
(`<module>/internal/partners`, or the folder that `component_namespaces`
gives it). `Register`, `Targets`, `Target` and `Names` do not change.

1. Add the import
   `httpclient "github.com/910-software-solutions/stego/registry/runtime/httpclient"`
   and change each of these names to `httpclient.<Name>`.
2. Give each `httpclient.Options` of a partner client `Partner: true` and
   `IdempotencyKey: httpclient.KeyAllowed`, as the emitted `Register` does.
   Without `Partner`, a request with no connection gives `ErrTransport`, not
   `ErrNotSent`, and a 3xx answer is not `ErrRedirect`.
3. Run `stego apply`. The file `client.go` of the partners package goes away.
4. Run `go build ./...` and `stego test`.

## Move a keycloak-provider fill to keycloak.HTTPSPlatform

**Breaking.** Do this action only when a fill or other code of the service
calls `New` or names `Options` of `<module>/out/keycloak` (or the folder that
`component_namespaces` gives keycloak-provider).

1. Import
   `keycloak "github.com/910-software-solutions/stego/registry/runtime/keycloak"`
   in place of `<module>/out/keycloak`. Keep the generated import only for the
   `<Kind>ClientIdentity`, `<Kind>ClientBinding` and `<Kind>AudienceBinding`
   helpers of your `managed_clients` kinds.
2. Change `New(Options{ServerURL: ..., Realm: ..., ClientID: ...,
   SecretFile: ..., CAFile: ...})` to `keycloak.New(keycloak.Options{` with the
   same fields and `Platform: keycloak.HTTPSPlatform{}` `})`.
3. If the service has otel-tracing, give the platform
   `Trace: tracing.TraceClientHTTP`, with `tracing` as
   `github.com/910-software-solutions/stego/registry/runtime/tracing`, to keep
   the client signals of each provider request.
4. Run `stego apply`. The file `client.go` of `out/keycloak` goes away.
5. Run `go build ./...` and `stego test`.

## Move a postgres-adapter, tenancy, health-check or idempotency caller to the runtime library

**Breaking.** Do this action only when a fill, a test or other code of the
service names one of the names below of the packages that postgres-adapter
(`<module>/out/internal/storage`), tenancy (`<module>/out/internal/tenancy`),
health-check (`<module>/out/health`) or idempotency
(`<module>/out/internal/idempotency`) emit, or of the folders that
`component_namespaces` gives them. The emitted constructors that the wiring
calls keep their names and signatures.

1. postgres-adapter: change `storage.ErrForeignTables` to
   `pgadapter.ErrForeignTables`, with the import
   `pgadapter "github.com/910-software-solutions/stego/registry/runtime/pgconn/pgadapter"`.
   `OpenDatabase`, `TenantConfig` and `CheckLedger` do not change. Code that
   opens a pool of its own with the opener's rules calls
   `pgadapter.Open(dsn, pgadapter.Options{})`; with otel-tracing, give
   `Options` the `Trace` `tracing.TraceDatabase` of
   `github.com/910-software-solutions/stego/registry/runtime/tracing`.
2. tenancy: change `tenancy.ErrIsolation`, `tenancy.ErrIsolationRole` and
   `tenancy.IsolationReport` to `tenant.ErrIsolation`,
   `tenant.ErrIsolationRole` and `tenant.IsolationReport`, with the import
   `tenant "github.com/910-software-solutions/stego/registry/runtime/tenant"`.
   `tenancy.Isolation(ctx, db)` does not change and runs the same checks.
   Code that runs the suite with `tenant.Isolation` itself gives an
   `IsolationConfig` with the runtime role, the owner role, the tables and the
   tenant column; the suite refuses one with no role or no column.
3. health-check: change `health.Monitor`, `health.Check`,
   `health.CheckTimeout`, `health.CheckInterval`, `health.MaxObservationAge` and
   `health.MaxChecks` of the emitted package to the same names of
   `github.com/910-software-solutions/stego/registry/runtime/health`. A call of
   the emitted `NewMonitor` with checks becomes a call of the runtime
   `NewMonitor(parent, checks...)`: the emitted `NewMonitor` takes only the
   parent context, and with the setting `database` the package holds only
   `NewDatabaseMonitor`.
4. idempotency: change `idempotency.SchemaSQL(purgeRole, runtimeRole)` to
   `Migration(purgeRole, runtimeRole)` of
   `github.com/910-software-solutions/stego/registry/runtime/idempotency`. The
   text is the same. `PurgeInterval` and `NewPurgeJob` do not change.
5. Run `stego apply`. These files go away: `isolation.go` loses its suite,
   `health.go` loses the monitor (with a browser application it goes away),
   and `schema.go` and `purge.go` of the idempotency package go away, with
   `fingerprint.go` when no operation takes the key. The service already
   requires the runtime library at the pin of its archetype.
6. Run `go build ./...` and `stego test`.

## Upgrade over the old label keys

Do this before you apply kubernetes-service 1.31.0 or kubernetes-workload 1.1.0 to a cluster.

1. List the namespaces that an allocator of an earlier release made:

   ```sh
   kubectl --context <context> get ns -l stego.dev/allocator
   kubectl --context <context> get ns -l stego.dev/allocation-profile
   ```

2. Each command must give no namespace. The new release reads only the new keys, so it does not own or protect
   a namespace with the old labels. If a namespace is in the list, release it with the earlier release before
   the upgrade, and allocate it again after the upgrade.
3. Apply the release. Each Pod of the service restarts one time, because the annotation of the configuration
   digest has a new key.

## A Go build fails with "could not import log/slog"

The Go command keeps an index of each module version of the module cache in
its build cache (`go env GOCACHE`). It makes the index one time and uses it
again, because it takes the content of a module version as fixed. A released
version of the STEGO runtime library never changes its content. A runtime
version that you fetched before its release, such as from a branch of a pull
request, can change its content and its sum before the release. Take such a
new sum only from the go.sum line of the project that gives the version, and
never turn off the check of sums (do not set GONOSUMDB, GONOSUMCHECK,
GOSUMDB=off or GOFLAGS=-insecure). When the
module cache then holds the new content and the build cache holds the index
of the old content, a Go build can fail with an error such as:

```text
could not import log/slog (open : no such file or directory)
```

The same error can come from `go build`, `go test` or `go vet`, and from
`stego test` or `stego deps`, which run Go commands. The error names a
package of the standard library, but the cause is the old index. To correct
it, clear the build cache, then build again:

```sh
go clean -cache
```

To build one time without the index, and keep the build cache, set
`GODEBUG=goindex=0` for that command only, such as
`GODEBUG=goindex=0 go build ./...`. When the error comes back, clear the build
cache. A build cache that more users or builds share has the same old index
for each of them: clear it when no build runs.
