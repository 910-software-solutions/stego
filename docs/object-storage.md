# Files in object storage, and a malware scan

A service with [files](files.md) keeps them in its PostgreSQL database. For many
or large files, one line moves them to a bucket of object storage, and one line
lets a scanner check each file before anyone reads it. This guide is for the
author of a service and for its operator.

A service that declares neither gets no setting, route, job or client of them.

## Switch them on

```yaml
files: {tenant_bytes: 100GiB, object_storage: true}

entities:
  - name: Document
    # ...
    fields:
      - name: content
        type: file
        max_bytes: 100MiB
        media_types: any
        scan: {provider: clamav, keep_refused: 72h}
```

| Line | What it does |
|---|---|
| `object_storage: true` | The files go to a bucket that the deployment names. A file has up to 5 GiB, an upload can go on after a break, and a download can take a part of a file |
| `scan` | ClamAV checks each new file of the field. `keep_refused` is how long the bytes of a refused file stay: 24 hours with no value, and at most 720h. `too_large` is for [videos over 2,000 MiB](#large-files) |

The routes stay the same. So does the permission: SpiceDB decides each request,
and the bucket needs no public address and no link.

## What a client sees

- **State.** With a scan, a file is `checking` after its upload, and then `ready`
  or `refused`. A download gives 404 until it is `ready`. The row shows the state.
- **The mark of the scan.** Each file of a field with a scan has the member `scan`.
  It is always there, also in the types of the generated clients, so show it to
  your readers. `passed`: the scanner checked the whole file and found nothing.
  `too_large`: the file is a video that is larger than the scanner takes, so nobody
  checked it. `none`: no scanner answered for it, such as for a file from before
  the field had a scan. The audit record has the mark too, and so has each change
  event of the row, as `"scan": {"<field>": "passed"}`.
- **A video that nobody scanned.** Its download has a name with the ending of its
  type, `.mp4` or `.mov`, and no other one: `holiday.mp4.exe` comes as `holiday.mp4`.
- **An upload that goes on.** The client starts with `Upload-Complete: ?0` and
  `Upload-Length`. The answer has the address of the upload in `Location`. `HEAD`
  on it tells the stored bytes in `Upload-Offset`, `PATCH` sends the next ones,
  and `DELETE` ends it. This is the IETF draft "Resumable Uploads for HTTP",
  version 16. An upload with no new byte for 24 hours goes. A new start for the
  same field replaces the one that did not end.
- **A part of a file.** `Range: bytes=0-1023` gives 206. The service decides, and
  for personal data writes its audit row, for each such request.

The TypeScript client does this by itself. It sends a file over 8 MiB in parts of
8 MiB, waits and goes on after a break, and tells the progress:

```ts
await client.uploadDocumentsContent({id, file}, {
  onProgress: (stored, size) => { bar.value = stored / size; },
});
```

The page must stay open: after a reload the person starts again. The Go client
sends each file in one request, of at most 24 hours. The TypeScript client gives a
download as a `Blob`, which the browser holds: for a large file, give the person a
link to the route of the browser backend, so the browser saves it. The [browser backend](files.md#clients) passes all
of this on. A page of another origin that calls the API directly can send a file
in one request, but it cannot read `Location` and `Upload-Offset`, so it cannot
go on after a break.

## Large files

A file of more than 100 MiB goes **straight to the bucket**, in sealed objects of
8 MiB, and the database holds no byte of it. So its upload needs the bucket: when
the bucket gives no answer, or this installation does not hold its mark, the upload
gets 503 `file.unavailable`, and a client that sends in parts goes on later from the
bytes that are stored. The first minute after the first start is such a time.

ClamAV checks a file of at most 2,000 MiB as a whole. A field with a scan and a
larger `max_bytes` must say what becomes of a larger file:

```yaml
      - name: content
        type: file
        max_bytes: 5GiB
        media_types: any
        scan: {provider: clamav, too_large: accept_video_not_scanned}
```

| `too_large` | A file over 2,000 MiB |
|---|---|
| `refuse`, or no value | `stego validate` refuses a `max_bytes` over 2,000 MiB |
| `accept_video_not_scanned` | A video is taken, and has the mark `too_large`. Each other file gets 413 `file.not_scannable` before its first byte |

A video here is `video/mp4` or `video/quicktime`. The camera of a phone makes
exactly these two: QuickTime (`.mov`) on an iPhone, and MP4 on Android. Such a
file must be a video from its first byte to its last one. The service reads its
form while it comes, and refuses it with 415 when it holds an unknown part, more
than 64 MiB that a player passes over, bytes behind its end, or an archive or a
document at its start or its end.

**This check looks at the form, and not at the content.** It finds mistakes and
simple tricks. A person who wants to can still put any bytes, such as a program,
into a small video, and they pass. What helps then: the file keeps the mark
`too_large`, and it always comes with the ending of a video, so a computer opens a
player and does not run it. So **show the mark to your readers**, such as "not
scanned". The member `scan` is required in each generated client
type, so a screen cannot miss it.

A field with no scan can take more than 2,000 MiB only when each of its
`media_types` is one of these two.

Large files have places of their own in a pod, 4 with 2 for one principal
(`STEGO_FILES_LARGE_TRANSFERS`, `STEGO_FILES_LARGE_TRANSFERS_PER_PRINCIPAL`), so
they hold up no other file. A request that lasts decides its permission again
before 10 minutes are over, and ends when the permission is gone. An access token
that ends in the middle ends no request: a program that calls the API with its own
token can finish the one file while its permission holds. Through the [browser
backend](files.md#clients), each transfer, also a small one, ends with the session:
within 10 minutes after the person signs out, and when the session ends by itself.
The browser backend has 4 places of its own for files of more than 100 MiB, 2 for
one person. Set `tenant_bytes`
to more than the largest file: 1 GiB, the value with none, holds no file of 5 GiB.

A pod of a release that does not know large files can delete the row of one during a
rollout. Its sealed objects then go from the bucket after two to three days.

`STEGO_FILES_HOME=database` does not bring a file of more than 100 MiB back, and the
health of the controller tells how many stay in the bucket.

## How a file gets to the bucket

An upload of at most 100 MiB always goes to the database first, in one transaction with its row. The
controller copies the sealed bytes to the bucket each minute, reads them back,
and then deletes them from the database. So:

- **The bucket is down:** uploads and the files that are still in the database go
  on. A download of a file in the bucket gives 503, after at most 10 seconds when
  the bucket takes the request and does not answer. Downloads from the bucket take
  at most half of the transfers of a pod, so they leave room for the others. When
  more than
  `STEGO_FILES_WAITING_BYTES` wait, a new upload gives 503 too.
- **The bucket sees no content.** Each file is sealed with its own key, which is in
  the database. Who reads the bucket sees bytes that nobody can open.
- **Small files stay.** A file of at most `STEGO_FILES_MOVE_ABOVE_BYTES` stays in the
  database.

## Prepare the bucket

1. Make a bucket for this service and this environment alone. Make it private.
2. Turn versions on, and add a rule that ends **old** versions after the retention
   of your database backups, at most 30 days. The service refuses a bucket with
   versions that never end, because a deleted file would stay, and one with a rule
   that ends current objects.
3. Make an access key that can read and write objects of this bucket, list it, and
   read its versions and lifecycle settings.
4. Put the key in the Secret `<service>-files-store` as one line,
   `<access key ID>:<secret access key>`, and set the variables below.
5. Open the way out from the pods to the bucket. `deploy/platform-requirements.yaml`
   names both needs.

| Setting | Meaning |
|---|---|
| `STEGO_FILES_STORE_URL` | The HTTPS address of the bucket, with its name in the host or as the path |
| `STEGO_FILES_STORE_REGION` | The region that the requests are signed for |
| `STEGO_FILES_STORE_CREDENTIAL_FILE` | The file with the access key. A new key needs no restart |
| `STEGO_FILES_STORE_CA_FILE` | Your own certificate authority, when the bucket has one |
| `STEGO_FILES_MOVE_ABOVE_BYTES` | 256 KiB with no value |
| `STEGO_FILES_WAITING_BYTES` | 10 GiB with no value |
| `STEGO_FILES_HOME` | Where the files live: `object-storage`, `database` or `stay` |

## Run ClamAV beside the controller

`clamd` has no password and no TLS, so it runs in the worker pod and listens on
`127.0.0.1:3310` only (`STEGO_FILES_CLAMAV_ADDRESS`). The generated base does not
hold it. Add it to the Deployment `<service>-worker` in your overlay:

- An image of ClamAV that you pin by its digest, with 3 to 4 GiB of memory.
- A way out to `database.clamav.net` on port 443, or your own mirror, for the
  signatures. When they are older than 7 days, the health of the controller
  tells it.
- These lines in `clamd.conf`, with sizes of at least the largest `max_bytes`:

```text
TCPSocket 3310
TCPAddr 127.0.0.1
StreamMaxLength 100M
MaxFileSize 100M
MaxScanSize 400M
AlertExceedsMax yes
```

For files of up to 2,000 MiB, set the first two sizes to `2000M` and the third to
`4000M`, add `MaxScanTime 1800000` (30 minutes, in milliseconds), and give the pod
8 GB of temporary disk: `clamd` writes each of the four files that it checks at one
time to its `TemporaryDirectory` first.

`AlertExceedsMax yes` is needed: without it, ClamAV calls a file clean that is over
one of its limits, such as malware in many archives. The controller tests this
every 5 minutes with a harmless archive. A ClamAV without the line gets no file:
the files stay in `checking`, and the health of the controller names the line.
Leave `MaxRecursion` as it is, or set at most 50: with more, ClamAV itself can stop
on a deep archive. ClamAV cannot look into an archive with a password.

All tenants share the scans. One tenant has at most three of the four at one time,
so its files, however many, do not keep those of others waiting.

While ClamAV gives no answer, files stay in `checking`, uploads go on, and the
health of the controller is degraded. Files that were stored before
the field had a `scan` are not checked. Remove `scan` from a field only when none
of its files is `checking`.

## Backups and copies

- **The bucket is no backup, and a backup of the database holds no file that is in
  the bucket.** A restore of the database finds the files again through the old
  versions, as long as they are kept.
- **A copy of the database for a test only reads the live bucket.** It removes and
  writes nothing there. Still, give a copy its own bucket, or set
  `STEGO_FILES_HOME=stay`, before it starts. One case is open: a copy of the disk of
  the database server that runs with the live settings while the live service
  stands still for more than 1 hour takes the bucket.
- **To make a restored database the live one**, stop the old service. The log line
  and the health of the controller name the mark that the bucket holds. Set
  `STEGO_FILES_STORE_TAKE_OVER` to it once, and take it away later.

## Change the storage

- **Another address of the same bucket:** set the new address. The bucket holds its
  own ID, and each file names that ID, so no file is lost.
- **Another bucket:** set the new one in `STEGO_FILES_STORE_*` and the old one in
  `STEGO_FILES_FORMER_STORE_*`. The service reads both and moves the files. Take
  the old one away when it holds nothing under `files/`. A file whose object is
  gone, such as after a restore, stays with the old one, and the health of the
  controller tells it; the other files move.
- **Back to the database:** set `STEGO_FILES_HOME=database` and wait until the bucket
  holds nothing under `files/`. A file of more than 100 MiB does not go back: delete
  its row first. Only then take `object_storage` out of the
  declaration. The migration Job refuses that release before.
- **Drop a file field:** as in [Change a file field](files.md#change-a-file-field).
  The controller removes the objects of the field. The drop of the **last** file
  field of the service also waits, with the SQLSTATE 23001 at the stage
  `migrate.tables`, while `SELECT count(*) FROM stego_files.objects` is not 0,
  because no job runs after it. Set `STEGO_FILES_HOME=database` in the release
  before, wait for 0, and run the Job again.

## What a delete leaves

A delete of a row removes the key of its file in the same transaction, so nobody
can open the object from then on. The controller removes the object after it, and
the old version ends with the rule of the bucket. A backup of the database can
hold the key for its retention, as [What a delete
leaves](operations.md#what-a-delete-leaves) tells for each value.
