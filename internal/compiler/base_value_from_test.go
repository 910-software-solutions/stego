package compiler

import (
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/declaration"
)

const callerBase = `kind: service
name: notes
archetype: rest-crud
language: go
base_path: /api/notes/v1
authorization: {provider: spicedb, schema_path: schema.zed, subject_from_identity: user}
entities:
  - name: Note
    resource_type: note
    permissions: {create: public, read: view, list: view, update: edit}
    public_reasons: {create: each member may write a note}
    fields:
      - {name: title, type: string}
      - {name: created_by, type: string}
      - {name: updated_by, type: string}
      - {name: made_by, type: string, value_from: caller_id}
collections:
  notes: {entity: Note, operations: [create, read, list, update]}
`

// callerMove is the release that moves the service of callerBase to fields with an ID, and that deletes nothing.
var callerMove = strings.NewReplacer(
	"{name: created_by, type: string}", `{name: created_by, type: string, default: "", writable: never}`,
	"{name: updated_by, type: string}", `{name: updated_by, type: string, default: "", writable: never}`,
	"      - {name: made_by,", "      - {name: created_by_id, type: string, optional: true, value_from: caller_id}\n      - {name: updated_by_id, type: string, optional: true, value_from: last_caller_id}\n      - {name: made_by,",
).Replace(callerBase) + `schema_changes:
  - {id: note-created-by-relax, kind: relax, entity: Note, field: created_by, definition: no default}
  - {id: note-updated-by-relax, kind: relax, entity: Note, field: updated_by, definition: no default}
  - {id: add-note-created-by-id, kind: add, entity: Note, field: created_by_id}
  - {id: add-note-updated-by-id, kind: add, entity: Note, field: updated_by_id}
schema_history:
  - {change: note-created-by-relax, phase: expand}
  - {change: note-updated-by-relax, phase: expand}
  - {change: add-note-created-by-id, phase: expand}
  - {change: add-note-updated-by-id, phase: expand}
`

func TestBaseValueFrom(t *testing.T) {
	t.Parallel()
	check := func(t *testing.T, head string) []BaseFault {
		t.Helper()
		got, err := CheckBase(BaseSource{Ref: "main", Commit: "c0ffee", Declaration: []byte(callerBase), Record: recordFor([]byte(callerBase))}, parseHead(t, head))
		if err != nil {
			t.Fatal(err)
		}
		return got.Faults
	}
	t.Run("ST-DECL-INV119-T A service that an earlier STEGO filled by name moves to the ID fields in one release that deletes nothing", func(t *testing.T) {
		t.Parallel()
		if got := check(t, callerMove); len(got) != 0 {
			t.Errorf("want no fault against the base, got %+v", got)
		}
		if got := declaration.Validate(parseHead(t, callerMove)); len(got.Entities) != 0 {
			t.Errorf("want no fault of the declaration, got %+v", got.Entities)
		}
	})
	for _, c := range []struct{ name, from, to, field, says string }{
		{"gets it", "{name: created_by, type: string}", "{name: created_by, type: string, value_from: caller_id}", "created_by", "add a field created_by_id with type: string, optional: true and value_from: caller_id"},
		{"gets that of the latest write", "{name: updated_by, type: string}", "{name: updated_by, type: string, value_from: last_caller_id}", "updated_by", "value_from: last_caller_id beside it"},
		{"loses it", ", value_from: caller_id}", "}", "made_by", "a client could write who made"},
		{"changes it", "value_from: caller_id}", "value_from: last_caller_id}", "made_by", "value_from: caller_id in the base and last_caller_id in the head"},
	} {
		t.Run("ST-DECL-INV119-T A stored field that "+c.name+" is refused, with the lines to write", func(t *testing.T) {
			t.Parallel()
			got := check(t, strings.Replace(callerBase, c.from, c.to, 1))
			if len(got) != 1 || got[0].Rule != ValueFromRule || got[0].Entity != "Note" || got[0].Field != c.field || !strings.Contains(got[0].Message, c.says) {
				t.Errorf("want one fault of %s that says %q, got %+v", c.field, c.says, got)
			}
		})
	}
	t.Run("ST-DECL-INV119-T A base that STEGO filled by name is refused in a release that changes nothing of it", func(t *testing.T) {
		t.Parallel()
		if got := declaration.Validate(parseHead(t, callerBase)).Entities; len(got) != 2 || !strings.Contains(got[0].Message, "created_by_id") || !strings.Contains(got[1].Message, "updated_by_id") {
			t.Errorf("want one fault for each of the two fields, got %+v", got)
		}
	})
}
