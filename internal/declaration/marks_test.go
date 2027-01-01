package declaration

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/910-software-solutions/stego/internal/types"
)

// marksOf gives the tree of treeService the trash and the archive, with each operation of them.
func marksOf(t *testing.T, service string) string {
	t.Helper()
	service = change(t, service, "    tree: {parent: parent_id,", "    trash: {keep_for: 30d}\n    archive: true\n    tree: {parent: parent_id,")
	service = change(t, service, "delete: remove}", "delete: remove, trash: edit, restore: edit, archive: remove, unarchive: remove}")
	return change(t, service, "path, size, shared]", "path, size, shared, trash, restore, list_trash, archive, unarchive, list_archive]")
}

// flatMarks is marksOf with no tree and none of its keys.
func flatMarks(t *testing.T) string {
	t.Helper()
	service := change(t, marksOf(t, treeService), "    tree: {parent: parent_id, max_depth: 20, max_rows: 10000, count_by: variant}\n", "")
	service = change(t, service, "children, path, size, shared, ", "")
	return change(t, service, "    can: [edit, remove]\n    shared: [viewer, editor]\n", "")
}

// markFaults gives the faults of ST-DECL-INV128 for the declaration and the schema.
func markFaults(t *testing.T, service, schema string) []ValidationError {
	t.Helper()
	return slices.DeleteFunc(checkTD03(t, service, schema), func(f ValidationError) bool { return f.Rule != ruleEntityMarks && f.Rule != ruleCollectionMarks })
}

// wantMarkFault expects one fault of a mark at the path that names each text and ST-DECL-INV128.
func wantMarkFault(t *testing.T, faults []ValidationError, path string, texts ...string) {
	t.Helper()
	if len(faults) != 1 || faults[0].Path != path {
		t.Errorf("want one fault at %s, got %+v", path, faults)
		return
	}
	for _, text := range append(texts, "(ST-DECL-INV128)") {
		if !strings.Contains(faults[0].Message, text) {
			t.Errorf("the fault does not say %q: %s", text, faults[0].Message)
		}
	}
}

func TestMarksDeclaration(t *testing.T) {
	const keep, permissions = "trash: {keep_for: 30d}", "trash: edit, restore: edit, archive: remove, unarchive: remove}"
	t.Run("ST-DECL-INV128-T A: an entity with trash, with archive or with both is accepted, with each operation and with none", func(t *testing.T) {
		both := marksOf(t, treeService)
		expectAccepted(t, checkTD03(t, both, treeSchema))
		expectAccepted(t, checkTD03(t, flatMarks(t), treeSchema))
		if warnings := append(MarkWarnings(readTD03(t, both)), TreeMarkWarnings(readTD03(t, both), compileTD03(t, treeSchema))...); len(warnings) != 0 {
			t.Errorf("an accepted trash and archive are warned about: %+v", warnings)
		}
		// A command can set the mark, so an operation of a collection is not needed.
		const operations = ", trash, restore, list_trash, archive, unarchive, list_archive]"
		expectAccepted(t, checkTD03(t, change(t, both, operations, "]"), treeSchema))
		expectAccepted(t, checkTD03(t, change(t, change(t, change(t, both, "    archive: true\n", ""), ", archive: remove, unarchive: remove", ""), ", archive, unarchive, list_archive]", "]"), treeSchema))
		expectAccepted(t, checkTD03(t, change(t, change(t, change(t, both, "    "+keep+"\n", ""), ", trash: edit, restore: edit", ""), ", trash, restore, list_trash", ""), treeSchema))
		for _, setting := range []string{"{}", "{keep_for: 1d}", "{keep_for: 365d}"} {
			expectAccepted(t, checkTD03(t, change(t, both, "{keep_for: 30d}", setting), treeSchema))
		}
		// An implicit field, no scope and an upsert are accepted: the operations act on the rows of the collection, and
		// a row in the trash does not count for the key.
		flat := flatMarks(t)
		expectAccepted(t, checkTD03(t, change(t, flat, "    scope: {space_id: Space}\n", "    scope: {space_id: Space}\n    implicit: {variant: leaf}\n"), treeSchema))
		upsert := change(t, change(t, flat, "operations: [create, read, update, delete, list,", "upsert_key: [name]\n    operations: [upsert, create, read, update, delete, list,"), "update: edit,", "update: edit, upsert: edit,")
		expectAccepted(t, checkTD03(t, upsert, treeSchema))
	})
	t.Run("ST-DECL-INV128-T B: a setting on an entity that cannot have it, a time out of range, a wrong permission and a field with a taken name are refused, naming the entity, the key and the fix", func(t *testing.T) {
		both := marksOf(t, treeService)
		name := "{name: name, type: string, max_length: 255}"
		for _, c := range []struct {
			name, old, new, path string
			texts                []string
		}{
			{"no days", keep, "trash: {keep_for: 0d}", "entities[1].trash.keep_for", []string{`keep_for is "0d"`, "from 1d to 365d"}},
			{"a year and a day", keep, "trash: {keep_for: 366d}", "entities[1].trash.keep_for", []string{`"366d"`, "leave it out"}},
			{"hours", keep, "trash: {keep_for: 720h}", "entities[1].trash.keep_for", []string{`"720h"`, "whole days"}},
			{"a part of a day", keep, "trash: {keep_for: 1.5d}", "entities[1].trash.keep_for", []string{`"1.5d"`}},
			{"no permission of trash", permissions, "restore: edit, archive: remove, unarchive: remove}", "entities[1].permissions.trash", []string{"declares trash", "no permission for trash", "in a command", "resource type node"}},
			{"no permission of restore", permissions, "trash: edit, archive: remove, unarchive: remove}", "entities[1].permissions.restore", []string{"no permission for restore"}},
			{"no permission of archive", permissions, "trash: edit, restore: edit, unarchive: remove}", "entities[1].permissions.archive", []string{"declares archive", "no permission for archive"}},
			{"no permission of unarchive", permissions, "trash: edit, restore: edit, archive: remove}", "entities[1].permissions.unarchive", []string{"no permission for unarchive"}},
			{"a public trash", "trash: edit,", "trash: public,", "entities[1].permissions.trash", []string{"its trash is public", "never public"}},
			{"a public unarchive", "unarchive: remove}", "unarchive: public}", "entities[1].permissions.unarchive", []string{"its unarchive is public"}},
			{"a reason for a public restore", "decides it}", "decides it, restore: each can}", "entities[1].public_reasons.restore", []string{"public_reasons.restore", "never public"}[1:]},
			{"a permission of the list of the trash", permissions, "list_trash: view, " + permissions, "entities[1].permissions.list_trash", []string{"permissions.list_trash", "the permission of restore decides it", "remove the entry"}},
			{"a permission of the list of the archive", permissions, "list_archive: view, " + permissions, "entities[1].permissions.list_archive", []string{"the permission of list decides it"}},
			{"a reason of the list of the archive", "decides it}", "decides it, list_archive: each can}", "entities[1].public_reasons.list_archive", []string{"public_reasons.list_archive"}},
			{"a field with the column of the trash", name, "{name: trashed_at, type: timestamp, optional: true}", "entities[1].fields[3].name", []string{`"trashed_at"`, "adds a column", "another name"}},
			{"a field with the column of the archive", name, "{name: archived_by, type: string}", "entities[1].fields[3].name", []string{"declares archive", `"archived_by"`}},
			{"a field with the column of the rows below", name, "{name: trashed_under, type: string}", "entities[1].fields[3].name", []string{`"trashed_under"`}},
			{"a field with the time of the trash", name, "{name: trash_time, type: string}", "entities[1].fields[3].name", []string{"the time at which the row went to the trash"}},
			{"a field with the end of the trash", name, "{name: purge__time, type: string}", "entities[1].fields[3].name", []string{`"purge__time"`, "deleted for good in the member purge_time"}},
			{"a field with the time of the archive", name, "{name: archive_time, type: string}", "entities[1].fields[3].name", []string{"the time at which the row was archived"}},
			{"a field with the mark of a row above", name, "{name: archive_inherited, type: bool}", "entities[1].fields[3].name", []string{"whether a row above it was archived"}},
		} {
			faults := markFaults(t, change(t, both, c.old, c.new), treeSchema)
			t.Run(c.name, func(t *testing.T) { wantMarkFault(t, faults, c.path, append(c.texts, `"Node"`)...) })
		}
		// A permission that the schema does not declare is refused as each other one (ST-DECL-INV22).
		expectOneFault(t, checkTD03(t, change(t, both, "trash: edit,", "trash: discard,"), treeSchema), "schema-names", `"discard"`, "entities[1].permissions.trash")
		// Each name is free on an entity that does not have its setting, and trashed_under on one that is no tree.
		expectAccepted(t, checkTD03(t, change(t, treeService, name, name+"\n      - {name: trashed_at, type: timestamp, optional: true}\n      - {name: archive_time, type: string, max_length: 9}"), treeSchema))
		expectAccepted(t, checkTD03(t, change(t, flatMarks(t), name, name+"\n      - {name: trashed_under, type: string, max_length: 9}"), treeSchema))
		// Another kind, another tenant, no resource type and no authorization: one fault for each setting.
		for _, c := range []struct {
			change func(*types.ServiceDeclaration)
			path   string
			text   string
		}{
			{func(s *types.ServiceDeclaration) { s.Entities[1].Kind = "ledger" }, "entities[1].kind", "kind ledger"},
			{func(s *types.ServiceDeclaration) { s.Entities[1].Tenant = types.TenantSystem }, "entities[1].tenant", "its tenant is system"},
			{func(s *types.ServiceDeclaration) { s.Entities[1].Tenant = tenantShared }, "entities[1].tenant", "its tenant is shared"},
			{func(s *types.ServiceDeclaration) { s.Entities[1].ResourceType = "" }, "entities[1].resource_type", "no resource type"},
			{func(s *types.ServiceDeclaration) { s.Authorization = nil }, "", "binds no authorization"},
		} {
			decl := readTD03(t, both)
			c.change(decl)
			faults := validateMarks(decl)
			if len(faults) != 2 || !strings.Contains(faults[0].Message, "declares trash, but") || !strings.Contains(faults[1].Message, "declares archive, but") {
				t.Errorf("%s: want a fault for each setting, got %+v", c.text, faults)
				continue
			}
			for i, setting := range []string{"trash", "archive"} {
				path := c.path
				if path == "" {
					path = "entities[1]." + setting
				}
				if faults[i].Path != path || !strings.Contains(faults[i].Message, c.text) || !strings.Contains(faults[i].Message, "remove "+setting) {
					t.Errorf("%s: the fault of %s is %+v", c.text, setting, faults[i])
				}
			}
		}
	})
	t.Run("ST-DECL-INV128-T C: an operation, a permission and a reason with no setting are refused, and an unprotected operation counts as one", func(t *testing.T) {
		both := marksOf(t, treeService)
		none := change(t, change(t, both, "    "+keep+"\n    archive: true\n", ""), ", "+permissions, "}")
		faults := markFaults(t, none, treeSchema)
		if len(faults) != len(types.MarkOperations) {
			t.Fatalf("want one fault for each operation, got %+v", faults)
		}
		for i, op := range types.MarkOperations {
			setting := "trash: {keep_for: 30d}"
			if op.OfArchive() {
				setting = "archive: true"
			}
			if faults[i].Path != fmt.Sprintf("collections.nodes.operations[%d]", 9+i) || !strings.Contains(faults[i].Message, fmt.Sprintf("the operation %q", op)) || !strings.Contains(faults[i].Message, "add "+setting+" to the entity, or remove the operation") {
				t.Errorf("the fault of %s: %+v", op, faults[i])
			}
		}
		for op, setting := range map[string]string{"trash": "trash", "restore": "trash", "archive": "archive", "unarchive": "archive"} {
			wantMarkFault(t, markFaults(t, change(t, treeService, "delete: remove}", "delete: remove, "+op+": edit}"), treeSchema), "entities[1].permissions."+op, "does not declare "+setting, "remove the entry")
			wantMarkFault(t, markFaults(t, change(t, treeService, "decides it}", "decides it, "+op+": each can}"), treeSchema), "entities[1].public_reasons."+op, "does not declare "+setting)
		}
		// ST-DECL-SP18: an operation that names no permission is unprotected.
		if operationUnprotected(readTD03(t, both)) {
			t.Error("an entity with each permission is unprotected")
		}
		for _, old := range []string{"trash: edit, ", "restore: edit, ", "archive: remove, "} {
			if !operationUnprotected(readTD03(t, change(t, both, old, ""))) {
				t.Errorf("without %q no operation is unprotected", old)
			}
		}
	})
	t.Run("ST-DECL-INV128-T D: list_archive needs a permission of list that is not public, which one fault names", func(t *testing.T) {
		both := marksOf(t, treeService)
		alone := change(t, change(t, both, "read, update, delete, list, children", "read, update, delete, children"), "list: view, create", "create")
		wantMarkFault(t, markFaults(t, alone, treeSchema), "entities[1].permissions.list", `collection "nodes" has the operation list_archive`, "names no permission for it", "such as view")
		public := change(t, change(t, both, "read: view, list: view, create", "read: view, list: public, create"), "decides it}", "decides it, list: each can}")
		wantMarkFault(t, markFaults(t, public, treeSchema), "entities[1].permissions.list", "declares it public")
		// The coverage of the operation list names the missing one when a collection has it, and the runtime data path adds none.
		covered := change(t, both, "list: view, create", "create")
		if faults := checkTD03(t, covered, treeSchema); len(faults) != 1 || faults[0].Rule != "authorization-coverage" {
			t.Errorf("want one fault of the coverage, got %+v", faults)
		}
		decl := readTD03(t, alone)
		if faults := validatePlannedReads(decl, plannedEntities(decl)); len(faults) != 0 {
			t.Errorf("the runtime data path names the list a second time: %+v", faults)
		}
	})
}

func TestMarkWarnings(t *testing.T) {
	const name = "{name: name, type: string, max_length: 255}"
	t.Run("ST-DECL-INV128-T E: a pii or a file field is warned about, naming the view that an erasure reads with", func(t *testing.T) {
		both := change(t, marksOf(t, treeService), name, "{name: name, type: string, max_length: 255, sensitivity: pii}\n      - {name: scan, type: file, media_types: [image/png], optional: true}")
		trash := change(t, both, "    archive: true\n", "")
		archive := change(t, both, "    trash: {keep_for: 30d}\n", "")
		for _, c := range []struct{ service, path, view, misses string }{
			{both, "entities[1].trash", "repo.With(command.Trashed | command.Archived)", "a row in the trash, and no list an archived row"},
			{trash, "entities[1].trash", "repo.With(command.Trashed)", "no read and no list of a command or a worker gives a row in the trash, so"},
			{archive, "entities[1].archive", "repo.With(command.Archived)", "no list of a command or a worker gives an archived row"},
		} {
			warnings := MarkWarnings(readTD03(t, c.service))
			if len(warnings) != 1 || warnings[0].Path != c.path || warnings[0].Found != "name, scan" || !strings.Contains(warnings[0].Message, c.view) || !strings.Contains(warnings[0].Message, c.misses) || !strings.Contains(warnings[0].Message, "ST-DECL-INV128") {
				t.Errorf("want one warning at %s that names %s, got %+v", c.path, c.view, warnings)
			}
			if !slices.ContainsFunc(Warnings(readTD03(t, c.service)), func(w ValidationError) bool { return w.Path == c.path }) {
				t.Errorf("the warnings of the declaration do not hold the one at %s", c.path)
			}
		}
		if warnings := MarkWarnings(readTD03(t, change(t, treeService, name, "{name: name, type: string, sensitivity: pii}"))); len(warnings) != 0 {
			t.Errorf("an entity with no setting is warned about: %+v", warnings)
		}
	})
	t.Run("ST-DECL-INV128-T S: the rows of a child entity that something writes do not hold a row in the trash, and those of any other entity that refers to it do", func(t *testing.T) {
		both := readTD03(t, marksOf(t, treeService))
		schema, node := compileTD03(t, treeSchema), both.Entities[1]
		ref := []types.Field{{Name: "node_id", Type: types.FieldTypeRef, To: "Node"}}
		line := types.Entity{Name: "Line", Fields: ref}
		own, part := line, types.Entity{Name: "Part", Fields: []types.Field{{Name: "line_id", Type: types.FieldTypeRef, To: "Line"}}}
		own.Fields = append(slices.Clone(ref), types.Field{Name: "after_id", Type: types.FieldTypeRef, To: "Line", Optional: true})
		shared := func(to string) types.Entity {
			e := line
			e.Fields = append(slices.Clone(ref), types.Field{Name: "item_id", Type: types.FieldTypeRef, To: to, Optional: true})
			return e
		}
		typed := line
		typed.ResourceType = "line"
		writes := []types.Command{{Name: "write", Writes: []string{"Line"}}}
		for _, c := range []struct {
			name             string
			entities         []types.Entity
			commands         []types.Command
			deletes, leaving bool
		}{
			{"no other entity", nil, nil, true, true},
			{"a written child entity", []types.Entity{line}, writes, false, true},
			{"a child entity that only a command reads", []types.Entity{line}, []types.Command{{Name: "read", Reads: []string{"Line"}}}, false, false},
			{"a child entity with a reference to another entity", []types.Entity{shared("Space")}, writes, false, false},
			{"a child entity with two references to the entity", []types.Entity{shared("Node")}, writes, false, false},
			{"an entity with a resource type", []types.Entity{typed}, writes, false, false},
			// A row that is not below the folder can name one of these lines.
			{"a child entity with a reference to itself", []types.Entity{own}, writes, false, false},
			{"a child entity to which another entity refers", []types.Entity{line, part}, writes, false, false},
		} {
			service := *both
			service.Entities, service.Commands = append(slices.Clone(both.Entities), c.entities...), c.commands
			if deletes, _ := TreeRemovable(&service, schema, node); deletes != c.deletes {
				t.Errorf("%s: a live folder is removable: %t, want %t", c.name, deletes, c.deletes)
			}
			if got := TreeLeavesTrash(&service, schema, node); got != c.leaving {
				t.Errorf("%s: a folder in the trash is removable: %t, want %t", c.name, got, c.leaving)
			}
			if warned := len(MarkWarnings(&service)) != 0; warned == c.leaving {
				t.Errorf("%s: keep_for is warned about: %t", c.name, warned)
			}
		}
	})
	t.Run("ST-DECL-INV128-T T: a keep_for is warned about when who may take a row to the trash is not who may delete it", func(t *testing.T) {
		both := marksOf(t, treeService)
		schema := compileTD03(t, treeSchema)
		for _, c := range []struct{ name, service, says string }{
			{"another permission", both, "edit decides who takes it there, and the schema does not prove that who has it also has remove"},
			{"no delete", change(t, change(t, both, "delete: remove, trash: edit", "trash: edit"), "update, delete,", "update,"), "the entity names no permission for delete"},
			{"the same permission", change(t, both, "trash: edit", "trash: remove"), ""},
			{"one that holds a delete", change(t, both, "delete: remove, trash: edit", "delete: edit, trash: remove"), ""},
			{"no keep_for", change(t, both, "{keep_for: 30d}", "{}"), ""},
		} {
			warnings := KeepForWarnings(readTD03(t, c.service), schema)
			if c.says == "" {
				if len(warnings) != 0 {
					t.Errorf("%s: warned about: %+v", c.name, warnings)
				}
				continue
			}
			if len(warnings) != 1 || warnings[0].Path != "entities[1].trash.keep_for" || !strings.Contains(warnings[0].Message, c.says) || !strings.Contains(warnings[0].Message, "for good 30d after") {
				t.Errorf("%s: want one warning that says %q, got %+v", c.name, c.says, warnings)
			}
		}
	})
	t.Run("ST-DECL-INV128-T F: keep_for on an entity to which another reference refers is warned about, naming each field", func(t *testing.T) {
		both := marksOf(t, treeService)
		note := func(kept string) string {
			return change(t, both, "collections:\n", "  - name: Note\n    "+kept+"\n    fields:\n      - {name: node_id, type: ref, to: Node}\ncollections:\n")
		}
		second := change(t, both, name, name+"\n      - {name: source_id, type: ref, to: Node, optional: true}")
		for _, c := range []struct{ name, service, says string }{
			{"another entity", note("resource_type: note"), `the field "node_id" of Note refers to it`},
			{"a child entity", note("tenant: owned"), `the field "node_id" of Note refers to it`},
			{"a dropped entity", note("dropped_by: note-drop"), `the field "node_id" of Note refers to it`},
			{"a second reference of the entity to itself", second, `the field "source_id" of Node refers to it`},
		} {
			warnings := MarkWarnings(readTD03(t, c.service))
			if len(warnings) != 1 || warnings[0].Path != "entities[1].trash.keep_for" || !strings.Contains(warnings[0].Message, c.says) || !strings.Contains(warnings[0].Message, "after 24 hours a health signal") {
				t.Errorf("%s: want one warning of keep_for, got %+v", c.name, warnings)
			}
			// With no keep_for nothing is deleted by itself.
			if warnings := MarkWarnings(readTD03(t, change(t, c.service, "{keep_for: 30d}", "{}"))); len(warnings) != 0 {
				t.Errorf("%s: a trash with no keep_for is warned about: %+v", c.name, warnings)
			}
		}
	})
	t.Run("ST-DECL-INV128-T G: a tree with trash and a rule that is wider than one parent is warned about with the reason, and one with its rules inside a parent is not", func(t *testing.T) {
		both := marksOf(t, treeService)
		upsert := change(t, both, "operations: [create, read,", "upsert_key: [name]\n    operations: [upsert, create, read,")
		for _, c := range []struct{ name, service, rule, fix string }{
			{"a unique field", change(t, both, name, "{name: name, type: string, max_length: 255, unique: true}"), "the unique field name", `also holds the parent "parent_id"`},
			{"a key without the parent", change(t, both, name, "{name: name, type: string, max_length: 255, unique_composite: [space_id, name]}"), "the unique fields space_id, name", `also holds the parent "parent_id"`},
			{"an invariant", both + "invariants:\n  - {name: one_name, kind: unique, on: Node, by: [name]}\n", "the invariant one_name", ""},
			{"an upsert key", upsert, "the upsert key of the collection nodes", ""},
		} {
			warnings := MarkWarnings(readTD03(t, c.service))
			if len(warnings) != 1 || warnings[0].Path != "entities[1].trash" || warnings[0].Found != c.rule || !strings.Contains(warnings[0].Message, c.rule+" is a rule that is wider than one parent") ||
				!strings.Contains(warnings[0].Message, "more than 100000 rows below it gets 409 tree.too_large") || !strings.Contains(warnings[0].Message, c.fix) || c.fix == "" && strings.Contains(warnings[0].Message, "unique_composite") {
				t.Errorf("%s: want one warning, got %+v", c.name, warnings)
			}
			// The archive counts each value, so it writes no row below.
			if warnings := MarkWarnings(readTD03(t, change(t, c.service, "    trash: {keep_for: 30d}\n", ""))); len(warnings) != 0 {
				t.Errorf("%s: an archive alone is warned about: %+v", c.name, warnings)
			}
		}
		inside := change(t, both, name, "{name: name, type: string, max_length: 255, unique_composite: [parent_id, name]}")
		if warnings := MarkWarnings(readTD03(t, inside)); len(warnings) != 0 {
			t.Errorf("a rule inside one parent is warned about: %+v", warnings)
		}
		// An upsert key of another entity is no rule of the tree.
		node := readTD03(t, both).Entities[1]
		if rule, reaches := node.TrashReachesBelow(nil, types.Collection{Entity: "Space", UpsertKey: []string{"name"}}); reaches {
			t.Errorf("the upsert key of another entity is a rule of the tree: %s", rule)
		}
	})
	t.Run("ST-DECL-INV128-T R: a child entity of an entity with trash is refused for a rule that is wider than the rows of one parent, and accepted with its rules inside the parent, with an archive alone and with a resource type of its own", func(t *testing.T) {
		const text = "{name: text, type: string, max_length: 255}"
		child := change(t, marksOf(t, treeService), "collections:\n", "  - name: Line\n    references:\n      node_id: {permission: edit}\n    fields:\n      - {name: node_id, type: ref, to: Node}\n      - "+text+"\ncollections:\n")
		expectAccepted(t, checkTD03(t, child, treeSchema))
		expectAccepted(t, checkTD03(t, change(t, child, text, "{name: text, type: string, max_length: 255, unique_composite: [node_id, text]}"), treeSchema))
		expectAccepted(t, checkTD03(t, child+"invariants:\n  - {name: one_text, kind: unique, on: Line, by: [node_id, text]}\n", treeSchema))
		for rule, service := range map[string]string{
			"the unique field text":  change(t, child, text, "{name: text, type: string, max_length: 255, unique: true}"),
			"the invariant one_text": child + "invariants:\n  - {name: one_text, kind: unique, on: Line, by: [text]}\n",
		} {
			wantMarkFault(t, markFaults(t, service, treeSchema), "entities[2].fields[0]", `entity "Line" is a child entity of Node`, rule+" is wider than the rows of one Node", `put "node_id" in the key of the rule`)
			archive := change(t, change(t, change(t, service, "    trash: {keep_for: 30d}\n", ""), ", trash: edit, restore: edit", ""), ", trash, restore, list_trash", "")
			if faults := markFaults(t, archive, treeSchema); len(faults) != 0 {
				t.Errorf("%s: an archive alone is refused: %+v", rule, faults)
			}
		}
	})
	t.Run("ST-DECL-INV128-T H: a trash and an archive that cannot take the rows below a row with it are warned about, with the reason and the fix", func(t *testing.T) {
		both := marksOf(t, treeService)
		const edit, remove = "permission edit = editor + remove + parent->edit", "permission remove = owner + space->add + parent->remove"
		for _, c := range []struct {
			op, old, new, path, fix string
		}{
			{"trash", edit, "permission edit = editor + remove", "collections.nodes.operations[9]", "parent->edit"},
			{"archive", remove, "permission remove = owner + space->add", "collections.nodes.operations[12]", "parent->remove"},
		} {
			schema := compileTD03(t, change(t, treeSchema, c.old, c.new))
			// edit holds remove, so only its own arrow proves it.
			warnings := TreeMarkWarnings(readTD03(t, both), schema)
			if len(warnings) != 1 || warnings[0].Path != c.path || warnings[0].Found != c.op || !strings.Contains(warnings[0].Message, `collection "nodes" has the operation `+c.op) ||
				!strings.Contains(warnings[0].Message, "409 tree.not_empty") || !strings.Contains(warnings[0].Message, c.fix) {
				t.Errorf("%s: want one warning at %s, got %+v", c.op, c.path, warnings)
			}
			// A command gets the same refusal, so with no operation the setting is named.
			quiet := change(t, both, ", trash, restore, list_trash, archive, unarchive, list_archive]", "]")
			if warnings := TreeMarkWarnings(readTD03(t, quiet), schema); len(warnings) != 1 || warnings[0].Path != "entities[1]."+c.op || !strings.Contains(warnings[0].Message, "a command has the operation "+c.op) {
				t.Errorf("%s: want one warning of the setting, got %+v", c.op, warnings)
			}
			if warnings := TreeMarkWarnings(readTD03(t, flatMarks(t)), schema); len(warnings) != 0 {
				t.Errorf("%s: an entity that is no tree is warned about: %+v", c.op, warnings)
			}
			decl := readTD03(t, both)
			for _, op := range types.MarkOperations {
				proved, reason := MarkProved(decl, schema, decl.Entities[1], op)
				want := decl.Entities[1].Permissions[op.DecidedBy()] != decl.Entities[1].Permissions[types.Operation(c.op)]
				if proved != want || (reason == "") != want {
					t.Errorf("without the arrow of %s, %s is proved %t: %s", c.op, op, proved, reason)
				}
			}
		}
		decl := readTD03(t, both)
		if proved, _ := MarkProved(decl, nil, decl.Entities[1], types.OpTrash); proved {
			t.Error("a tree with no schema is proved")
		}
		decl.Entities[1].Tree = nil
		if proved, reason := MarkProved(decl, nil, decl.Entities[1], types.OpTrash); !proved || reason != "" {
			t.Errorf("an entity that is no tree is not proved: %s", reason)
		}
	})
}

func TestMarkOperations(t *testing.T) {
	t.Run("ST-DECL-INV128-T I: each change of a mark is a POST that takes an idempotency key and a write of the row, and each list a GET, in each place that lists the operations", func(t *testing.T) {
		for _, op := range types.MarkOperations {
			by := map[types.Operation]types.Operation{types.OpListTrash: types.OpRestore, types.OpListArchive: types.OpList}[op]
			if by == "" {
				by = op
			}
			method := "GET"
			if op.ChangesMark() {
				method = "POST"
			}
			if op.DecidedBy() != by || writesRows(op) || writeOperations[op] != op.ChangesMark() || operationMethods[op] != method || !types.ValidOperations[op] {
				t.Errorf("%s: decided by %s, names another row %t, writes %t, method %s", op, op.DecidedBy(), writesRows(op), writeOperations[op], operationMethods[op])
			}
			// A scoped collection decides a change of a mark on the row alone, and a list on its parent too (ST-SUP-Q156).
			if slices.Contains(rowOperations, op) != op.ChangesMark() {
				t.Errorf("%s: a scoped collection decides it on the row alone: %t", op, !op.ChangesMark())
			}
		}
		both := marksOf(t, treeService)
		expectAccepted(t, checkTD03(t, both+"error_type_base: https://errors.example.com/spaces/\nidempotency: {required_on: [create, trash, restore, archive, unarchive]}\n", treeSchema))
		fault := expectOneFault(t, checkTD03(t, both+"idempotency: {required_on: [create, list_trash]}\n", treeSchema), "idempotency-required-on", "list_trash", "GET")
		if !slices.Equal(fault.Allowed, []string{"archive", "create", "patch", "restore", "trash", "unarchive"}) {
			t.Errorf("the fault allows %v", fault.Allowed)
		}
		// The warning of a permission that does not need the read of the parent comes for each change of a mark.
		service := change(t, change(t, both, "[create, read, update, delete, list, children, path, size, shared, trash, restore, list_trash, archive, unarchive, list_archive]", "[archive, trash]"), "    can: [edit, remove]\n    shared: [viewer, editor]\n", "")
		warnings := ScopedAccessWarnings(readTD03(t, service), compileTD03(t, treeSchema))
		if len(warnings) != 2 || warnings[0].Path != "entities[1].permissions.trash" || warnings[1].Path != "entities[1].permissions.archive" {
			t.Errorf("want a scoped-access warning of the trash and of the archive, got %+v", warnings)
		}
	})
	t.Run("ST-DECL-INV128-T J: a declaration with neither setting has the YAML, the JSON, the faults and the warnings of a STEGO that does not know them", func(t *testing.T) {
		entity, collection := types.Entity{Name: "Space", Fields: []types.Field{{Name: "name", Type: types.FieldTypeString}}}, types.Collection{Name: "spaces", Entity: "Space"}
		for _, encode := range []func(any) ([]byte, error){json.Marshal, yaml.Marshal} {
			for _, value := range []any{entity, collection} {
				data, err := encode(value)
				if err != nil {
					t.Fatal(err)
				}
				for _, key := range []string{"trash", "archive"} {
					if strings.Contains(strings.ToLower(string(data)), key) {
						t.Errorf("%T with no %s encodes it: %s", value, key, data)
					}
				}
			}
		}
		// No fault and no warning of a declaration with neither setting has a word of them, also not in the values that it allows.
		decl, schema := readTD03(t, treeService), compileTD03(t, treeSchema)
		notices := append(append(Warnings(decl), TreeMarkWarnings(decl, schema)...), ScopedAccessWarnings(decl, schema)...)
		notices = append(notices, checkTD03(t, change(t, treeService, "[create, read, update,", "[creates, update,")+"idempotency: {required_on: [read]}\n", treeSchema)...)
		if len(notices) < 4 {
			t.Fatalf("the fixture gives only %+v", notices)
		}
		for _, notice := range notices {
			if text := fmt.Sprintf("%+v", notice); strings.Contains(text, "trash") || strings.Contains(text, "archive") {
				t.Errorf("a declaration with neither setting gets %s", text)
			}
		}
	})
}

func TestMarkChanges(t *testing.T) {
	// history gives the service with the changes and the steps, each as change phase.
	history := func(service string, changes []string, steps ...string) string {
		var out strings.Builder
		out.WriteString(service + "schema_changes:\n")
		for _, change := range changes {
			id, kind, _ := strings.Cut(change, " ")
			fmt.Fprintf(&out, "  - {id: %s, kind: %s, entity: Node}\n", id, kind)
		}
		out.WriteString("schema_history:\n")
		for _, step := range steps {
			change, phase, _ := strings.Cut(step, " ")
			fmt.Fprintf(&out, "  - {change: %s, phase: %s}\n", change, phase)
		}
		return out.String()
	}
	both, none := marksOf(t, treeService), treeService
	t.Run("ST-DECL-INV57-T A change of a mark names its entity alone", func(t *testing.T) {
		wantNoFault(t, schemaFaults(t, history(both, []string{"t trash", "a archive"}, "t expand", "a expand")))
		wantNoFault(t, schemaFaults(t, history(none, []string{"t untrash", "a unarchive"}, "t expand", "a expand")))
		for _, kind := range []string{"trash", "archive", "untrash", "unarchive"} {
			for _, value := range []string{"field: name", "from: x", "fill_value: 1", "definition: x", "relation: viewer"} {
				service := change(t, history(both, []string{"m " + kind}, "m expand"), "entity: Node}\nschema", "entity: Node, "+value+"}\nschema")
				key, _, _ := strings.Cut(value, ":")
				wantFault(t, schemaFaults(t, service, "schema-change-kind"), `"m"`, key)
			}
		}
	})
	t.Run("ST-DECL-INV58-T A change of a mark agrees with the setting of the entity at its step, and the changes of one mark take turns", func(t *testing.T) {
		cycle := []string{"t trash", "u untrash", "v trash"}
		wantNoFault(t, schemaFaults(t, history(both, cycle, "t expand", "t contract", "u expand", "u contract", "v expand")))
		wantNoFault(t, schemaFaults(t, history(none, cycle[:2], "t expand", "t contract", "u expand")))
		wantNoFault(t, schemaFaults(t, history(both, []string{"a archive", "b unarchive", "c archive"}, "a expand", "b expand", "b contract", "c expand")))
		// The table that an add step makes comes first, and a trash after it is a change of a table with rows.
		wantNoFault(t, schemaFaults(t, history(both, []string{"n add", "t trash"}, "n expand", "t expand")))
		for _, c := range []struct {
			name, service, says string
		}{
			{"a trash of an entity with none", history(none, []string{"t trash"}, "t expand"), "does not declare trash"},
			{"an archive of an entity with none", history(none, []string{"a archive"}, "a expand"), "does not declare archive"},
			{"an untrash of an entity that keeps it", history(both, []string{"t untrash"}, "t expand"), "still declares trash"},
			{"an unarchive of an entity that keeps it", history(both, []string{"a unarchive"}, "a expand"), "still declares archive"},
			{"a second trash", history(both, []string{"t trash", "u trash"}, "t expand", "u expand"), `"t" gives the entity trash already`},
			{"a second untrash", history(none, []string{"t untrash", "u untrash"}, "t expand", "t contract", "u expand"), `"t" takes trash from the entity already`},
			{"an untrash while the trash is open", history(none, cycle[:2], "t expand", "u expand"), `"t" of the same mark is not finished`},
			{"an untrash before the contract step of the trash", history(none, cycle[:2], "t expand", "u expand", "t contract"), `"t" of the same mark is not finished`},
			{"a trash before the step that adds the entity", history(both, []string{"t trash", "n add"}, "t expand", "n expand"), "declares no such entity"},
			{"a trash of an entity that is not declared", change(t, history(both, []string{"t trash"}, "t expand"), "kind: trash, entity: Node", "kind: trash, entity: Leaf"), "declares no such entity"},
		} {
			faults := schemaFaults(t, c.service, "schema-change-entity")
			if !slices.ContainsFunc(faults, func(f ValidationError) bool {
				return strings.Contains(f.Message, c.says) && strings.HasSuffix(f.Path, ".entity") && !strings.Contains(f.Message, `the field ""`)
			}) {
				t.Errorf("%s: no fault says %q: %v", c.name, c.says, faults)
			}
		}
		for _, column := range []string{"trashed_at", "archived_by", "trashed_under"} {
			drop := both + "schema_changes:\n  - {id: mark-drop, kind: drop, entity: Node, field: " + column + ", definition: \"string, after name\"}\nschema_history:\n  - {change: mark-drop, phase: expand}\n"
			wantFault(t, schemaFaults(t, drop, "schema-change-entity"), "adds to the table of an entity with trash or archive itself", column)
		}
	})
	t.Run("ST-DECL-INV59-T An archive has an expand step only, and each other change of a mark has a contract step too", func(t *testing.T) {
		wantFault(t, schemaFaults(t, history(both, []string{"a archive"}, "a expand", "a contract"), "schema-step"), `"a"`, "archive has an expand step only")
		wantNoFault(t, schemaFaults(t, history(both, []string{"t trash"}, "t expand", "t contract")))
		wantNoFault(t, schemaFaults(t, history(none, []string{"t untrash", "a unarchive"}, "t expand", "a expand", "t contract", "a contract")))
	})
	t.Run("ST-DECL-INV61-T A change of a mark has no backfill, so it needs no controller mode", func(t *testing.T) {
		wantNoFault(t, schemaFaults(t, history(both, []string{"t trash", "a archive"}, "t expand", "a expand")+"modes: [api]\n", "schema-change-mode"))
	})
}
