# Versions of an API

An app that was written for a major version of your API works with each release
of that version. So a release takes nothing out of its API and changes nothing
that an app uses (ST-GEN-INV46). `stego compat`, `stego plan` and `stego apply`
refuse such a release, and name the field or the operation.

To take something out, make a new major version. The same program serves both,
for example `/api/shop/v1` and `/api/shop/v2`, on the same rows
(ST-DECL-INV129). You need no second deployment and no second database.

What you add needs no new version: a field, an operation, a longer limit or a
new enum value goes into each version that the service serves. A new name of a
field or an entity needs none either. See
[Give a field or an entity a new name](schema-changes.md#give-a-field-or-an-entity-a-new-name).

## Start version 2

1. Change the number at the end of `base_path`, and name version 1 in
   `earlier_versions`.
2. Put `last_version: 1` on each thing that version 2 does not have.

```yaml
base_path: /api/shop/v2
earlier_versions:
  - {version: 1, deprecated: 2027-01-10, until: 2027-06-30}
entities:
  - name: Customer
    fields:
      - {name: name, type: string, max_length: 200}
      - {name: fax, type: string, optional: true, last_version: 1}
collections:
  customers:
    entity: Customer
    operations: [create, read, list, update, patch]
    old_operations: [{name: delete, last_version: 1}]
    patchable: [name, fax]
```

- `api_version` is optional. It is the version that the OpenAPI document states
  (`info.version`), three numbers with the number of the address first, such as
  `api_version: 2.1.0` beside `base_path` and `{version: 1, api_version: 1.4.7, ...}`
  in `earlier_versions`. Raise the second number when you add something, and the
  third when only the behavior changes. With none, a document states the first
  version of its address, such as `2.0.0`.
- `deprecated` is the day from which version 1 is old. `until` is the last day,
  in UTC, on which an app can count on it.
- When you change the number and forget version 1, `stego compat` refuses the
  release and gives the line to write.

| Thing | How it leaves the next version |
|---|---|
| A field | `last_version` on the field. It stays in `patchable`, `events` and the other lists |
| A collection, a command or a query | `last_version` on it |
| One operation of a collection | move it from `operations` to `old_operations` |
| The patch of a field that the next version still shows | move it from `patchable` to `old_patchable`, such as `old_patchable: [{name: color, last_version: 1}]` |
| An old name of a field or an entity | the `last_version` of its `old_names` entry |

## Change something that version 1 has

A version keeps the type, the limits and the default of a field. Give the new
form another name:

- **Another type, a narrower limit, a field that becomes secret:** add a new
  field, and put `last_version: 1` on the old one. The code of the service keeps
  the two in step while both versions run.
- **Another answer or request of a command:** add a second command with the same
  route, and put `last_version: 1` on the old one. Version 1 uses the old one,
  and version 2 the new one. Over gRPC, give each command its own method, such as
  `shop.v1.Orders/Close` and `shop.v2.Orders/Close`.
- **A new required field:** give it a default, because an app of version 1 does
  not send it.
- **A required field that leaves version 2:** make it optional or give it a
  default, because an app of version 2 does not send it. Checking tells you.

STEGO compares forms. It cannot see that the same field gets another meaning. Use
a new field for this too.

## What an app sees

| | Version 1 | Version 2 |
|---|---|---|
| A field with `last_version: 1` | as before | not in an answer, and refused in a body, `fields`, `orderBy` and `search` |
| An update (`PUT`) that leaves such a field out | clears it, as before | keeps the stored value |
| Links and the kind | those of version 1 | those of version 2 |
| OpenAPI document | `/api/shop/v1/openapi`, each operation deprecated | `/api/shop/v2/openapi` |
| Headers | `Deprecation`, `Sunset` and a `Link` to the document | none of them |

The headers are on each answer of version 1, also on a refusal, so an app can warn
its developers in time. `Deprecation` is a date of
[RFC 9745](https://www.rfc-editor.org/rfc/rfc9745.html), and `Sunset` one of
[RFC 8594](https://www.rfc-editor.org/rfc/rfc8594). A gRPC call of a method of
version 1 gets the same values as the header metadata `deprecation` and `sunset`.

Fills, events, rows and the audit log hold all fields and know no version. The
permissions and the rate limits are the same for both: a caller has one budget.

A generated client, SDK or CLI uses the current version. The one of an earlier
release goes on with version 1.

A browser service passes on each path below its `api_prefix`. With
`/api/shop` as the prefix, a page can use both versions. With `/api/shop/v1`, it
can use version 1 only.

## Take version 1 out

1. Read the counter `stego.api.version.requests`. Its attribute
   `stego.api.version` is the version, so it shows whether an app still uses
   version 1.
2. Wait until the day after `until`. From then on `stego validate` warns that
   version 1 is over. The service goes on serving it until you take it out.
3. Take the entry out of `earlier_versions`, and each thing with
   `last_version: 1` out of the declaration. A stored field also needs a schema
   change of the kind `drop`. See [schema changes](schema-changes.md).

`stego compat` refuses the release before that day. You can move `until` to a
later day at any time, and never to an earlier one, because apps count on the day
that the service told them.

## Take something out at once

A field that must not be seen any longer, such as one that shows a private value,
can go in one release. Write the reason:

```yaml
api_breaks:
  - {field: Customer.fax, reason: it shows a private number}
  - {operation: "GET /api/shop/v1/customers/{id}", reason: it shows the rows of others}
  - {parameter: Stego-Region, reason: each request now names its region}
```

Each check prints a warning with the reason. The entry lets this one change pass,
in this one release. An entry for a parameter counts for each operation that has it.
An app that uses the thing stops working.

## Limits

- An entity of the kind `ledger` takes no `last_version`: each version shows it
  whole.
- Two things have one name only when they are one: a name that version 1 shows for
  one field cannot be the name of another field in version 2.
