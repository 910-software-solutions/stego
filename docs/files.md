# Files

A row can have a file: a photo, a sound, a PDF, or any other bytes. The file is
in the PostgreSQL database of the service, sealed with a key of its own. The
permission of the row decides each upload and each download, and the file goes
with its row. This guide is for the author of a service and for its operator.
The example that the tests run is in
`internal/compiler/testdata/files/project`.

For many or large files, a bucket of object storage can hold them, and a scanner
can check them (see [Files in object storage, and a malware
scan](object-storage.md)).

A service that declares no file field gets no table, route, job, setting or
permission of files.

## Declare a file field

```yaml
entities:
  - name: Document
    resource_type: document
    permissions: {create: public, read: view, list: view, upload: edit, delete: edit}
    public_reasons: {create: a new document is decided on edit of its album through the reference album_id}
    references:
      album_id: {relation: album, permission: edit}
    fields:
      - { name: album_id, type: ref, to: Album }
      - { name: name, type: string, max_length: 200, format: file_name, sensitivity: pii }
      - name: content
        type: file
        max_bytes: 10MiB
        media_types: [application/pdf, image/jpeg, image/png]
        name_from: name
collections:
  documents:
    entity: Document
    operations: [create, read, delete, list]
```

| Setting | Value |
|---|---|
| `max_bytes` | The most bytes of one file: 1 byte to 25 MiB, or to 5 GiB with [object storage](object-storage.md). With no value, 10 MiB |
| `media_types` | A list of 1 to 20 of the types that STEGO can check: `image/jpeg`, `image/png`, `image/webp`, `image/heic`, `video/mp4`, `video/quicktime`, `application/pdf`, `audio/flac` and `audio/wav`. Or the word `any` alone |
| `name_from` | The string field of the entity that gives the name of the file at a download. Give that field `format: file_name`, which refuses a path, a control character and a name such as `..` |
| `versions` | `keep`: an upload to a row that has a file adds a version, and each earlier one stays readable. With no value, a row takes one file, one time. See [Keep the versions of a file](#keep-the-versions-of-a-file) |
| `counts_as_view` | `false` for a preview, such as a small picture that a list shows: its download is no view of the row (see [Download](#download)). With no value, `true` |
| `sensitivity` | `pii` with no value, because a file can show a person. `public` says that the file is no personal data. It does not open the file to all: the permission decides each download in both cases |

The entity needs a resource type, a collection with `read`, and `upload` in its
`permissions`. That permission cannot be `public`. An entity can have more than
one file field, such as a photo and a small preview picture that the browser
made. STEGO makes no preview.

A file field cannot be secret, unique, in a key, computed or in a change event,
it has no default, and no create, update or patch takes it. `stego validate`
names the field and the reason. The service needs the key ring of the secret
fields (see [Rotate and back up the key
ring](operations.md#rotate-and-back-up-the-key-ring-of-the-secret-fields)).

### What `any` means

With a list, the first bytes of a file must show one of its types, and the type
that the client states must be the same. A page, a drawing with scripts and a
program get 415.

With `any`, the service takes each file. It keeps the type that the first bytes
show when STEGO knows it, and `application/octet-stream` for each other file. It
never keeps the type that the client states. So a person can store a harmful
file, and another person can download it. `stego validate` gives a warning for
such a field that declares no [scan](object-storage.md). No browser opens a download as a page (see
[Download](#download)).

## Upload and download

Each file field adds two routes to the collection of its entity. The OpenAPI
document describes them.

### Upload

```sh
curl -X PUT --data-binary @plan.pdf -H 'Content-Type: application/pdf' \
  -H "Authorization: Bearer $TOKEN" -H "Stego-Tenant: $TENANT" \
  https://shop.example.com/api/files/v1/documents/<id>/content
```

1. Create the row. The answer shows the field with the state `empty`.
2. Send the bytes with `PUT <collection path>/<id>/<field>`. The request must
   state its length.
3. Read the row, or a list. The field shows the state `ready`, the size, the type
   and the SHA-256 of the file, so a screen can show a list of files with no
   download.

| Answer | Meaning |
|---|---|
| 201 | The file is stored |
| 200 | The row has the same bytes already. A client can send an upload again after a broken connection |
| 409 `file.exists` | The row has another file, and the field does not keep versions: create a new row for a new file |
| 411, 413, 415 | No length; larger than `max_bytes`, or no space for the tenant (`file.space`); a type that the field does not take |
| 404 | The caller has no permission, or the row is not there |
| 429 with `Retry-After` | The caller or the tenant is over a [rate limit](commands-queries-workers.md#limit-requests). An upload and a download count one request each |
| 503 with `Retry-After` | Each place for a transfer is in use |

An upload writes one audit row and the change event of an update. It calls no
slot of the collection. A client can give `Repr-Digest: sha-256=:<base64>:`.
Then the service refuses bytes with another hash.

### Download

`GET <collection path>/<id>/<field>` gives the bytes. The service decides the
read on each request, also for one that ends in 304. The answer always has
`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff` and
`Content-Security-Policy: sandbox`, so a browser saves a file and does not open
it as a page of the service. No route gives a link that works with no token
and no `Stego-Tenant`, so a page fetches a file with the client.

Before the first byte, the service writes one audit row for each download, also
of a file that is no personal data. So an audit can tell who downloaded a file
from who only saw its row. The row has the action `read` and the operation
`download`, and its state holds the permanent `field_id` and the `version` of
the file (with `audit.level: metadata` an audit row holds no state). With no
audit row, the service sends no byte.

When a collection of the entity serves `viewers`, a download also shows the
person among [who viewed the row](activity.md#what-counts-as-a-view), with the
time in `last_downloaded`.

A download is a read of personal data when the field is `pii`, or when the field
of `name_from` is `pii`. Then the answer has `Cache-Control: no-store`, and a
request that gets no byte, such as a `HEAD`, writes an audit row with the
operation `download-check`. For each other file, the browser can keep the bytes
and asks the service again each time. An answer 304 is no download.

A page that shows 30 photos costs 30 downloads, 30 decisions and 30 audit rows,
and nobody opened a photo. So give the entity a second file field for the
preview, with `counts_as_view: false`, and let the page show that one. Its
download is no view of the row. It writes no audit row when the field and its
`name_from` are `public`. A preview that is personal data still writes one,
because each read of personal data is recorded. The person who saw only the
previews is then not in the record of a public file.

A service with a file field cannot have a query with the name `download` or
`download-check`, because the audit gives these names to the reads of files.

A photo of a telephone can hold the place where it was made. STEGO stores the
bytes as they are and removes nothing.

### Keep the versions of a file

With `versions: keep`, a person can upload a changed file to the same row. The
earlier files stay, with the numbers 1, 2, 3 and so on.

The client must name the version that it replaces, so that two people who change
one file cannot lose the work of one of them. It gives the `ETag` of the upload or
of the download in `If-Match`. This is the `sha256` of the row, in quotation
marks:

```sh
curl -X PUT --data-binary @plan-2.pdf -H 'Content-Type: application/pdf' \
  -H "Authorization: Bearer $TOKEN" -H 'If-Match: "<sha256>"' \
  https://shop.example.com/api/files/v1/documents/<id>/content
```

| Answer | Meaning |
|---|---|
| 201 | The file is the new version. The answer holds its number in `version` |
| 200 | The last version has the same bytes already. No version is made |
| 412 `file.version_changed` | Another version is there. Read the row again, and show the person what changed |
| 428 `file.version_required` | The row has a file, and the request has no `If-Match` |

The first upload of a row needs no `If-Match`.

| Request | Answer |
|---|---|
| `GET <collection path>/<id>/<field>` | The last version |
| `GET <collection path>/<id>/<field>/versions` | A page of the versions, the last one first, each with its number, size, type, hash and time. It takes `pageSize` and `cursor` |
| `GET <collection path>/<id>/<field>/versions/<version>` | The bytes of one version |

The permission of `read` decides each of these requests, as a download. A
download of an old version has the name that the row has now.

- **Who made a version:** the audit row of its upload tells it. The list does not.
- **Space:** each version counts in the space of the tenant.
- **Delete:** a delete of the row deletes each version. No request deletes one
  version alone. To take the content of one version away, delete the row.
- **A fill:** a command or a worker that gives the row another file adds a version
  too. It holds the row with `lock: true`, so it needs no `If-Match`.
- **An old version as the last one:** upload its bytes again. No request copies it.
- **Object storage:** each version is in the same store as the last one, and a
  move of the store takes all of them. An earlier version takes `Range`, and a
  download of it writes the same audit row, with its number.
- **An upload in parts:** put `If-Match` on the request that starts it. Another
  version can come before the last part. The last request then gets 412
  `file.version_changed`, and the upload is gone.
- **A scan:** each version waits for its own answer. A version that the scanner
  refused stays in the list, and nobody can read it.
- **A new name of the field:** a field with `old_names` has all routes of this page
  under each of its names, with the same versions.
  A refusal names the field as the request did. A client that you generate now has the
  methods of the new name alone.

## Commands and workers

### A command that takes files

A command can take many small files with its request, such as 1,000 short sounds:

```yaml
commands:
  - name: add-clips
    resource_type: album
    permission: edit
    resource_member: albumId
    route: POST /albums/{albumId}/clips:add
    writes: [Clip, Album]
    fill: add-clips
    files: {members: [clips.sound], max_count: 1000, max_bytes: 16MiB}
```

`members` names the string members of the request that hold the name of a file.
`max_count` is 1 to 1,000 (100 with no value) and `max_bytes` 1 byte to 16 MiB
for all files together (4 MiB with no value). One file has at most 1 MiB.

The client sends `multipart/form-data`. The first part has the name `request` and
holds the JSON. One part for each file follows, with the name that the JSON gives
it. A request with no file has the part `request` alone. The service decides the
permission of the command after this part and before a byte of a file. A part that is missing, or that the request does not name, gives 400 and
changes nothing. The fill gets a file by its name:

```go
rows[i].Sound, err = h.File(clip.Sound)
```

`CreateAll` writes up to 1,000 rows with their files in one transaction.

### A file that a fill makes

`h.NewFile("application/pdf", data)` makes a file from bytes, for a row that the
fill then creates or updates. The files that one call makes have at most 4 MiB
together. A worker does the same.

### Delete a parent with many files

`DeleteAll` deletes up to 1,000 rows with their files. For a parent with more
children, use `DeleteSome` in a command: each call deletes the next rows of a list
and tells whether more are there. The client calls the command again until no
more are there, and then deletes the parent. A list that `DeleteSome` reads needs
`lock: true`, and the entity needs `lock_at_most` for the rows of one call. No
route of a collection deletes in steps.

After thousands of deletes, the relay of the outbox has much to do. The
permission of a new row can then come some seconds later than usual. A client
that uploads at once after a create sends the `Authz-Revocation-After` of that
create with `Prefer: wait=5`.

## Clients

- **TypeScript:** `client.uploadDocumentsContent({id, file})` takes a `Blob`, and
  `client.downloadDocumentsContent({id})` gives a `Blob` and the name of the
  file. A command with files takes `files: {<name>: blob}` beside `body`.
- **Versions in TypeScript:** give `ifMatch: <the etag of the upload or the download>` to the
  upload. `client.listDocumentsContentVersions` and
  `client.downloadDocumentsContentVersion` read the versions. The error has the
  codes `file.version_changed` and `file.version_required` in `apiCode` with no
  setting.
- **Go:** `UploadDocumentsContentWithResponse` takes a `FileUpload` with a reader,
  its size and its type, and holds no more than a piece of it in memory.
  `DownloadDocumentsContentWithResponse` writes to a writer. `DownloadName` gives
  the name of the file. The method of a command with files is
  `AddClipsWithFiles`.
- **A browser through the browser backend:** give the OpenAPI document of the API
  in `file_documents` (see the README of the component browser-backend).
  Without it, the backend takes at most 1 MiB for a request.

A client ends a transfer after 40 seconds and 1 second for each 64 KiB, and the
service after 30 seconds and 1 second for each 64 KiB. A proxy before the service
must allow the same: a body of the largest `max_bytes`, and a time limit of at
least 7 minutes for 25 MiB. For ingress-nginx, set `proxy-body-size` and
`proxy-read-timeout`, and turn the request buffer off.

## Run a service with files

| Setting | Meaning |
|---|---|
| `STEGO_FILES_TENANT_BYTES` | The most bytes that the files of one tenant take. It wins over `files: {tenant_bytes: 5GiB}` of the declaration. With neither, 1 GiB |
| `STEGO_FILES_TRANSFERS` | The most uploads and downloads of a pod at one time: 1 to 256, and 16 with no value |
| `STEGO_FILES_TRANSFERS_PER_PRINCIPAL` | The most of them for one principal: 4 with no value |
| `STEGO_FILES_ROW_GONE_WAIT` | How long a file stays whose row is gone while no delete named it: `0s` to `720h`, and `24h` with no value. A delete of a row never waits |
| `STEGO_FILES_REMOVE_SHARE` | The largest share of the files, in percent, that one cleaning may remove because their rows are gone: 1 to 100, and 10 with no value |

- **Places:** each upload and download takes one place of the pod, and a command
  takes one for each 4 MiB of its request. The service decides the permission
  first, so a person with no permission takes no place.
  - A tenant that is alone can take 14 of the 16 places. An eighth of the places
    always stays free for a tenant that comes, because a slow transfer can last
    minutes.
  - While another tenant is active, a tenant takes at most three quarters, 12 of
    16. A tenant is active while it has a transfer, and for 5 minutes after its
    last one. No transfer that runs is ended.
  - The last place of a tenant goes only to a person with none.
  - A person with no transfer waits at most 5 seconds for a place. A person who
    has one gets no more than what is free at that moment.
  - In a service with `tenancy: {kind: single}`, the one tenant has all places, 16
    of 16, and its persons share them in the same way.

  A transfer with no place gets 503 `file.busy` with `Retry-After`. An account
  that may write can hold its places with a slow connection, so limit the
  connections of one address before the service.
- **Memory:** one transfer takes at most 8 MiB, also for a file of 25 MiB. All
  places together take at most half of `GOMEMLIMIT`, or the pod does not start.
  The 16 transfers need a `GOMEMLIMIT` of 256 MiB. The generated Deployments set
  384 MiB, which is enough for 24.
- **Disk:** the database, its WAL, its replicas and its backups grow by the bytes
  of the files. An upload of 25 MiB writes more than 25 MiB of WAL. Watch the
  disk (see [Alert on a full disk](operations.md#alert-on-a-full-disk-or-no-memory-of-the-database)).
- **Space of a tenant:** the service counts the bytes of each tenant. An upload
  over the limit gets 413 `file.space`. To give one tenant another limit, set
  `limit_bytes` of its row in `stego_files.usage`.
- **Cleaning:** the controller removes an upload that did not end after 1 hour. It
  runs each 10 minutes. It also removes a file whose row is gone while no delete
  named the file, but only 24 hours after it first saw this. So a policy that was
  dropped or rows that were deleted by hand cost no file when you put them back in
  this time. The log then has `files.row.gone` with the number of files. Set
  another time with `STEGO_FILES_ROW_GONE_WAIT`.
- **A cleaning that stops:** the cleaning removes no file of an entity whose rows
  seem to be gone in these cases. The daily search of the [object
  storage](object-storage.md) follows the same rules for its objects.
  - The tables, their policies or the rights of the service are not as the schema
    states. The log names each difference. Run the migration Job, or put back what
    was changed by hand.
  - More than 10 percent of the files would go in one run, or all of them. Up to 10
    files can always go beside others that stay. If the rows went on purpose, such
    as with a large delete by hand, set `STEGO_FILES_REMOVE_SHARE` to `100` until
    the files are gone.

  The log then has `files.removal.stopped`, and the health of the controller tells
  the reason. Nothing else stops: a delete of a row removes its file as always.
- **Keys:** each file has a key of its own, sealed with the first key of the key
  ring. A rotation of the ring seals the keys of the files again, and does not
  write the bytes again.

### What a delete leaves

A delete of a row removes its file in the same transaction. The bytes stay in the
files of the database until a vacuum, in the WAL archive and in the backups for
their retention, as for the row (see [What a delete
leaves](operations.md#what-a-delete-leaves)). A copy that a person downloaded is
out of the reach of STEGO.

Two things go later than the row:

- **An upload that is open when its row goes:** its sealed pieces stay until the
  upload ends, 7 minutes at most for 25 MiB, or until the cleaning when its pod
  stops, about 70 minutes at most. An upload in parts, with [object
  storage](object-storage.md), waits for its client: its sealed bytes stay for up to
  24 hours. No request can read them.
- **A delete by a pod of the release before the file field:** that pod deletes the
  row and does not know the file. This can occur during the rollout that adds the
  first file field of an entity. The cleaning of the new release removes the file
  after `STEGO_FILES_ROW_GONE_WAIT`, 24 hours with no value. After a rollback no cleaning runs, so the file stays
  until the release with the field runs again.

## Change a file field

- **Drop:** a file field, or an entity with one, can be dropped only when no file
  of it is left, because the release that does not know the field would leave the
  files behind. The migration Job refuses the step otherwise, at expand and at
  contract, with the SQLSTATE 23001 at the stage `migrate.tables`. Delete the rows
  with the release before, and run the Job again. The contract step removes the
  uploads that did not end and the files of deleted rows, and gives their space
  back. The last file field of a service with object storage has [one more
  condition](object-storage.md#change-the-storage).
- **Keep versions from now on:** add `versions: keep` to a field with files. The
  files that are there are the version 1, and no schema change is needed. Do it in
  a release after the one that brings the STEGO release with versions: a pod of an
  older STEGO release that writes the row takes the number out of the answers until
  the next upload.
- **Keep no versions any more:** take `versions` away. The earlier versions stay
  until their row is deleted, count in the space, and no request reads them.
- **Retype and seal:** a file field takes none of these schema changes. Each of them
  makes a new column, and the value of a file field only points to bytes that
  are sealed already. Add another field and drop the old one.
