package compiler

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"golang.org/x/mod/semver"
	"gopkg.in/yaml.v3"

	"github.com/910-software-solutions/stego/internal/registry"
	"github.com/910-software-solutions/stego/internal/types"
)

func TestMarksCompile(t *testing.T) {
	t.Run("ST-DECL-INV128-T K: validate and plan give the warning of a tree whose trash refuses a row with rows below it", func(t *testing.T) {
		project := t.TempDir()
		if err := os.MkdirAll(filepath.Join(project, "authz"), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(project, "authz", "schema.zed"), treeDeclarationSchema)
		marked := strings.NewReplacer("    tree:", "    trash: {}\n    tree:", "delete: remove", "trash: remove, restore: view", "[children, delete]", "[children, trash]").Replace(treeDeclaration)
		var service types.ServiceDeclaration
		if err := yaml.Unmarshal([]byte(marked), &service); err != nil {
			t.Fatal(err)
		}
		warnings := scopedAccessWarnings(&service, project)
		if len(warnings) != 1 || warnings[0].Rule != "collection-marks" || warnings[0].Path != "collections.nodes.operations[1]" || !strings.Contains(warnings[0].Message, "409 tree.not_empty") {
			t.Fatalf("want the one warning of the trash, got %+v", warnings)
		}
	})
	t.Run("ST-DECL-INV128-T L: a trash or an archive that a head gives an entity of the base or takes from it is refused with the change to declare, and passes with it", func(t *testing.T) {
		const entity = "  - name: User\n"
		plain := string(userManagementBase(t))
		with := func(settings string) string {
			text := strings.Replace(plain, entity, entity+settings, 1)
			if text == plain {
				t.Fatal("the base has no User")
			}
			return text
		}
		stepped := func(service string, kinds ...string) string {
			for _, kind := range kinds {
				service = withChanges(service, "  - {id: user-"+kind+", kind: "+kind+", entity: User}\n", "  - {change: user-"+kind+", phase: expand}\n")
			}
			return service
		}
		contracted := func(service, kind string) string {
			return strings.TrimRight(service, "\n") + "\n  - {change: user-" + kind + ", phase: contract}\n"
		}
		trash, archive, both := with("    trash: {keep_for: 30d}\n"), with("    archive: true\n"), with("    trash: {}\n    archive: true\n")
		suggest := func(kinds ...string) []SuggestedChange {
			var out []SuggestedChange
			for _, kind := range kinds {
				out = append(out, SuggestedChange{ID: "user-" + kind, Kind: kind, Entity: "User", Phase: "expand"})
			}
			return out
		}
		for _, c := range []struct {
			name, base, head string
			says             []string
			suggest          []SuggestedChange
		}{
			{"a trash added", plain, trash, []string{"gives User the setting trash", "declare a trash step", "unique indexes"}, suggest("trash")},
			{"an archive added", plain, archive, []string{"gives User the setting archive", "declare an archive step"}, suggest("archive")},
			{"both added", plain, both, []string{"the setting trash", "the setting archive"}, suggest("trash", "archive")},
			{"a trash taken", trash, plain, []string{"takes the setting trash from User", "come back to life", "declare an untrash step", "no command calls it"}, suggest("untrash")},
			{"an archive taken", archive, plain, []string{"takes the setting archive from User", "declare an unarchive step"}, suggest("unarchive")},
			{"a trash with its step", plain, stepped(trash, "trash"), nil, nil},
			{"both with their steps", plain, stepped(both, "trash", "archive"), nil, nil},
			{"the contract step of a trash", stepped(trash, "trash"), contracted(stepped(trash, "trash"), "trash"), nil, nil},
			{"another keep_for", trash, strings.Replace(trash, "30d", "7d", 1), nil, nil},
			{"a trash taken with its step", trash, stepped(plain, "untrash"), nil, nil},
			{"an archive taken with its step", archive, stepped(plain, "unarchive"), nil, nil},
			{"the contract step of an untrash", stepped(plain, "untrash"), contracted(stepped(plain, "untrash"), "untrash"), nil, nil},
			{"a trash taken after the step that gave it", contracted(stepped(trash, "trash"), "trash"), contracted(stepped(plain, "trash"), "trash"), []string{"takes the setting trash from User"}, suggest("untrash")},
		} {
			base := []byte(c.base)
			check, err := CheckBase(BaseSource{Ref: "main", Commit: "c0ffee", Declaration: base, Record: recordFor(base)}, parseHead(t, c.head))
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			var text string
			var suggested []SuggestedChange
			for _, fault := range check.Faults {
				if fault.Rule != BaseCompatRule || fault.Entity != "User" {
					t.Errorf("%s: %+v, want faults of User alone", c.name, fault)
				}
				text += fault.Message
				suggested = append(suggested, fault.Declare...)
			}
			if !slices.Equal(suggested, c.suggest) || len(check.Faults) != len(c.suggest) {
				t.Errorf("%s: %+v, want the suggestions %+v", c.name, check.Faults, c.suggest)
			}
			for _, part := range c.says {
				if !strings.Contains(text, part) {
					t.Errorf("%s: no fault says %q: %s", c.name, part, text)
				}
			}
			if len(check.Warnings) != 0 {
				t.Errorf("%s: the warnings are %+v", c.name, check.Warnings)
			}
		}
	})
	t.Run("ST-DECL-INV128-T M: an untrash and an unarchive are refused while a collection of the release that runs has the operation that sets the mark, and name each command and worker that can write the entity", func(t *testing.T) {
		service := func(change func(*types.ServiceDeclaration)) *types.ServiceDeclaration {
			s := &types.ServiceDeclaration{Entities: []types.Entity{{Name: "Node", Trash: &types.Trash{}, Archive: true}, {Name: "Space"}}}
			change(s)
			return s
		}
		for mark, kind := range map[types.Operation]string{types.OpTrash: "untrash", types.OpArchive: "unarchive"} {
			head := service(func(s *types.ServiceDeclaration) {
				s.SchemaChanges = []types.SchemaChange{{ID: "node-off", Kind: kind, Entity: "Node"}}
				s.SchemaHistory = []types.SchemaStep{{Change: "node-off", Phase: "expand"}}
			})
			for _, op := range types.MarkOperations {
				base := service(func(s *types.ServiceDeclaration) {
					s.Collections = []types.Collection{{Name: "nodes", Entity: "Node", Operations: []types.Operation{types.OpRead, op}}, {Name: "spaces", Entity: "Space", Operations: []types.Operation{mark}}}
				})
				faults := untrashFaults(base, head)
				if op != mark {
					// The way to bring the rows back stays open.
					if len(faults) != 0 {
						t.Errorf("%s with the operation %s: %+v", kind, op, faults)
					}
					continue
				}
				if len(faults) != 1 || faults[0].Entity != "Node" || len(faults[0].Declare) != 0 || !strings.Contains(faults[0].Message, "the operation "+string(mark)+" in the collections nodes, ") || !strings.Contains(faults[0].Message, "first release a version that keeps the setting") {
					t.Errorf("%s with the operation %s: want one fault, got %+v", kind, op, faults)
				}
				// A step that the base has is no step of the head.
				base.SchemaChanges, base.SchemaHistory = head.SchemaChanges, head.SchemaHistory
				if faults := append(untrashFaults(base, head), marksRuntimeFaults(&AppliedState{}, base, head, "v0.900.0")...); len(faults) != 0 {
					t.Errorf("%s in the base: %+v", kind, faults)
				}
			}
			writes := service(func(s *types.ServiceDeclaration) {
				s.Commands = []types.Command{{Name: "sweep", Writes: []string{"Node"}}, {Name: "count", Reads: []string{"Node"}}, {Name: "rename", Writes: []string{"Space"}}}
				s.Workers = []types.Worker{{Name: "tidy", Writes: []string{"Node"}}}
			})
			if faults := untrashFaults(writes, head); len(faults) != 0 {
				t.Errorf("%s: a command alone is refused: %+v", kind, faults)
			}
			warnings := untrashWarnings(writes, head)
			call := map[types.Operation]string{types.OpTrash: "calls Trash", types.OpArchive: "calls Archive"}[mark]
			if len(warnings) != 1 || warnings[0].Entity != "Node" || !strings.Contains(warnings[0].Message, "the command sweep, the worker tidy can write it") || !strings.Contains(warnings[0].Message, call) {
				t.Errorf("%s: want one warning that names sweep and tidy, got %+v", kind, warnings)
			}
		}
	})
	t.Run("ST-DECL-INV128-T N: a step of a mark is refused while the release that runs has a runtime library whose schema check does not know its indexes", func(t *testing.T) {
		applied := func(version string) *AppliedState {
			state := &AppliedState{Components: map[string]ComponentState{"postgres-adapter": {}}}
			if version != "" {
				state.Archetype = &ArchetypeState{Runtime: &registry.RuntimePin{Version: version}}
			}
			return state
		}
		base := &types.ServiceDeclaration{}
		for _, kind := range []string{"trash", "archive", "untrash", "unarchive", "tree"} {
			head := &types.ServiceDeclaration{SchemaChanges: []types.SchemaChange{{ID: "node-change", Kind: kind, Entity: "Node"}}, SchemaHistory: []types.SchemaStep{{Change: "node-change", Phase: "expand"}}}
			for version, refused := range map[string]bool{"": true, "v0.899.0": true, "v0.900.0": false, "v0.901.0": false} {
				faults := marksRuntimeFaults(applied(version), base, head, "v0.900.0")
				if want := refused && kind != "tree"; (len(faults) == 1 && faults[0].Entity == "Node" && strings.Contains(faults[0].Message, "v0.900.0 or later")) != want || !want && len(faults) != 0 {
					t.Errorf("%s on %q: %+v, want a fault %t", kind, version, faults, want)
				}
			}
			if faults := marksRuntimeFaults(&AppliedState{}, base, head, "v0.900.0"); len(faults) != 0 {
				t.Errorf("%s with no postgres-adapter: %+v", kind, faults)
			}
		}
	})
	t.Run("ST-DECL-INV128-T O: the architecture model gives each operation of the trash and the archive its decision, and a service with neither keeps its model and its view", func(t *testing.T) {
		before, plain := deriveFixture(t, nestedFixture(t))
		if verbs := matrixVerbs(before); !slices.Equal(verbs, collectionVerbs[:7]) {
			t.Errorf("the view of a service with neither has the operations %v", verbs)
		}
		if strings.Contains(string(plain), "trash") || strings.Contains(string(plain), "unarchive") {
			t.Error("the model of a service with neither names one")
		}
		in := nestedFixture(t)
		folder := &in.Service.Entities[1]
		folder.Trash, folder.Archive = &types.Trash{}, true
		for _, op := range types.MarkOperations {
			if op.ChangesMark() {
				folder.Permissions[op] = "edit"
			}
		}
		in.Service.Collections[2].Operations = append(in.Service.Collections[2].Operations, types.MarkOperations...)
		model, _ := deriveFixture(t, in)
		if verbs := matrixVerbs(model); !slices.Equal(verbs, append(slices.Clone(collectionVerbs[:7]), "trash", "restore", "list_trash", "archive", "unarchive", "list_archive")) {
			t.Errorf("the view has the operations %v", verbs)
		}
		found := 0
		for _, check := range model.Access.Checks {
			verb, ok := strings.CutPrefix(check.Subject, "operation:shelf-folders.")
			op := types.Operation(verb)
			if !ok || !op.OfMarks() {
				continue
			}
			found++
			if check.ResourceType != "folder" || check.Permission != folder.Permissions[op.DecidedBy()] || check.Source.Declaration != "entities[1].permissions."+string(op.DecidedBy()) {
				t.Errorf("%s decides %s#%s from %s", verb, check.ResourceType, check.Permission, check.Source.Declaration)
			}
			// A list names the shelf of the path as its deepest resource, and a change of a mark the folder.
			if len(check.Ancestors) != 1 || check.Ancestors[0].Decided == op.ChangesMark() {
				t.Errorf("%s has the ancestors %+v", verb, check.Ancestors)
			}
		}
		if found != len(types.MarkOperations) {
			t.Errorf("the model has %d operations of the marks", found)
		}
	})
}

// TestMarksRuntimeVersion fails until the bump that releases the schema check for the indexes of a mark sets
// MarksRuntimeVersion: with the placeholder, stego compat accepts a step after which the pods that run cannot restart.
func TestMarksRuntimeVersion(t *testing.T) {
	t.Run("ST-DECL-INV128-T P: the version of the runtime library that a step of a mark needs is a release that the archetype pins, or one before it", func(t *testing.T) {
		first := "v" + MarksRuntimeVersion
		if !semver.IsValid(first) || semver.Prerelease(first) != "" {
			t.Fatalf("MarksRuntimeVersion gives %s, a placeholder: set it, in the bump that releases the trash and the archive, to the new version of the runtime library, with no v before it", first)
		}
		archetype, err := os.ReadFile(filepath.Join("..", "..", "registry", "archetypes", "rest-crud", "archetype.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		pin := regexp.MustCompile(`(?m)^  version: (v\S+)$`).FindSubmatch(archetype)
		if pin == nil || semver.Compare(first, string(pin[1])) > 0 {
			t.Fatalf("MarksRuntimeVersion gives %s, after the runtime library %q that the archetype pins", first, pin)
		}
	})
}
