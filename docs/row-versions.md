# The version of a row

Two people can open one record at the same time. With no check, the second
one to save replaces the change of the first one, and nobody sees it. STEGO
prevents this for each stored row. The app sends the version of the row that
it read. The service refuses a change when the row has another version now.

This is the rule for every entity. It needs no line in `service.yaml`, and no
line turns it off.

## What the service gives

STEGO keeps a version for each stored row. It is 1 when the row is made, and
each write of the row raises it by one. The service gives it in two places:

- The header `ETag` of each answer that holds one row, such as `ETag: "7"`:
  the read, the create, the update, the patch, the upsert, and a command that
  writes the row that it names.
- The member `version` of each row, such as `"version": 7`, also of each row
  of a list. An app that edits from a list thus needs no second read. A list
  with `fields` gives the member too.

The version is of the row, not of the form of the answer. Two versions of an
API that serve the same row give the same version.

## What the app sends

A change of a stored row names the version that the app read, in the header
`If-Match`:

```
PATCH /api/shop/v1/orders/0192...
If-Match: "7"
```

| The request | The answer | The code |
|---|---|---|
| `If-Match` names the version of the row | the change is made | |
| no `If-Match`, or `If-Match: *` | 428, nothing changed | `row.version_required` |
| another version, or text that is not the tag of a version | 412, nothing changed | `row.version_changed` |

The rule is for an update, a patch, a delete and an upsert, and for a command
that changes the row that it names. A move of a row to another parent is an
update of its reference, so it has the same rule.

- **An upsert** needs `If-Match` only when the row of its key exists. For a new
  key, send `If-None-Match: *` in its place: see "The first save of an upsert".
  An `If-Match` for a key with no row gets 412.
- **A command** needs it when its fill updates or deletes the row of its
  resource. A command that only reads that row needs none. Over gRPC the version
  goes in the metadata `if-match`, and comes back in the metadata `etag`; a
  missing one is `InvalidArgument`, and an old one is `Aborted`.
- **A create** needs no version: no row is there yet.
- **A patch that you send again** with the same `Idempotency-Key` gets the stored
  answer, not 412, because the change was made once.
- **`*`** does not name a version. RFC 9110 permits it for "any version", but it
  would let an app go round the rule.

An app that forgets the version gets this answer the first time that it
changes a row:

```json
{
  "status": 428,
  "code": "row.version_required",
  "detail": "a change of a stored Order names the version that it was made on: send the ETag of the last read of the Order in the header If-Match, such as If-Match: \"7\"; each row also gives it as the member version"
}
```

The answers do not tell an app that a row exists. 428 comes before the service
reads the row, so it is the same for each ID. 412 comes after the permission
of the caller: a caller that may not change the row gets the same 404 as for a
row that is not there.

## After a 412

The row changed after the app read it. Read it again, make the change on what
you read, and send it with the new version. Do not send the old body with the
new version: that replaces the change of the other person, which the rule
prevents. When a person made the change in a form, show them the new values.

A 412 can also come from your own change: an update that you send again after a
lost answer finds the version that the first one made. The read shows it: when
the row has your values, the change is done.

409 is another answer: a value that must be unique is taken, or two writes met
at the same moment.

## The first save of an upsert

An upsert finds its row by a key, so an app can save a row that it never read.
Send `If-None-Match: *` with the first save. It says: make a new row, and
change none.

| The row of the key | The answer | The code |
|---|---|---|
| is not there | 201, with the `ETag` of the new row | |
| is there | 412, nothing changed | `row.exists` |

A phone can lose the answer of its first save and send the save again. The
second one then gets 412 `row.exists`, because the first one made the row. Go on
like this:

1. Read the row, with a list that filters on the key.
2. When the row has the values that you sent, the save is done.
3. When it has others, somebody else made it. Show them, or make your change on
   them, and send it with the version of the row in `If-Match`, without
   `If-None-Match`.

```ts
async function saveSetting(name: string, value: string) {
  try {
    return (await client.upsertSettings({ifNoneMatch: "*", body: {name, value}})).body;
  } catch (error) {
    if (!(error instanceof SDKError && error.versionChanged)) throw error;
  }
  const {body: found} = await client.listSettings({search: `name = '${name.replaceAll("'", "''")}'`});
  return found.items[0]; // With your value, the save is done. With another one, show it before you change it.
}
```

A new key with neither header also makes the row, and a stored row with neither
header gets 428. `If-None-Match: *` gives the clearer answer. When the insert
meets a row that the caller may not see, or two first saves meet at the same
moment, the answer can be 409.

## A file of a row

An upload raises the version of its row. Read the row again before the next
change of it. An upload itself needs no version of the row: a file field takes
one file, and a second one gets 409. A field with `versions: keep` takes the next
file, and its `If-Match` names the file and not the row: see
[Files](files.md).

## The generated clients

**TypeScript.** A change takes the row that was read, as the input `read`. The
client sends its version. A change with no `read` does not compile.

```ts
let {body: order} = await client.readOrders({id});
for (let attempt = 1; ; attempt++) {
  try {
    await client.patchOrders({id, read: order, body: {note: addLine(order.note, line)}});
    break;
  } catch (error) {
    if (!(error instanceof SDKError && error.versionChanged) || attempt === 3) throw error;
    ({body: order} = await client.readOrders({id})); // Another change came first: decide again on the new row.
  }
}
```

**Go.** `IfMatch` gives the header for the version of the row that was read, and
`VersionChanged` tells the 412.

```go
for attempt := 1; ; attempt++ {
	read, err := client.ReadOrdersWithResponse(ctx, id, &sdk.ReadOrdersParams{})
	if err != nil || read.JSON200 == nil {
		return fmt.Errorf("read the order: %d %w", read.StatusCode(), err)
	}
	order := read.JSON200
	answer, err := client.PatchOrdersWithResponse(ctx, id, &sdk.PatchOrdersParams{IfMatch: sdk.IfMatch(order.Version)}, change(order))
	if err != nil {
		return err
	}
	if !sdk.VersionChanged(answer.StatusCode()) || attempt == 3 {
		return result(answer)
	}
}
```

**CLI.** A command that changes a row reads the row first and sends its version.
Give `--if-version 7` to change only the version that you saw. An upsert has no
row to read by its ID, so it needs `--if-version` when the row exists. `apply`
sends the version that its lookup read.

## Workers, jobs and rows that a fill reads

A worker or a job needs no version. It reads and writes the row in one
transaction, and the lock of the row holds back the others.

## The field `generation`

An entity can have the field `generation`. The server raises it when it writes
the row, for a controller that reports which state it has seen. It is not the
version, and `If-Match` does not take it.

## One limit

An upsert finds its row by a key. When somebody deletes the row and makes a new
one with the same key, the versions start at 1 again, so an old version can fit
the new row. An app that must see this compares the member `id`.
