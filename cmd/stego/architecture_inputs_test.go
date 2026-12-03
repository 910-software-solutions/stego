package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/compiler"
	"github.com/910-software-solutions/stego/internal/registry"
	"gopkg.in/yaml.v3"
)

// otherComponentNotes are hand-written notes of the service folder that describe components the service does not
// have, so a derivation that read them would show them.
const otherComponentNotes = "# notes\n\nThe service talks to the PaymentsGateway over gRPC and stores its notes in MongoNotesStore.\n" +
	"A LegacyLedger component reads every change.\n"

// scopedDeclaration is the declaration of ST-GEN-TD03 with a second entity Page, which refers to its note, and the
// pages as a collection scoped by their note, so the model has a scoped collection, whose ancestors name a
// scope_source (security review sec-96, G2). An added entity needs no schema step.
var scopedDeclaration = strings.Replace(smallServiceDeclaration, "collections:\n",
	"  - name: Page\n    resource_type: page\n    permissions: {create: public, read: view, list: view}\n"+
		"    public_reasons: {create: a new page is decided on view of its note through the reference note_id}\n"+
		"    references:\n      note_id: {relation: note, permission: view}\n"+
		"    fields: [{name: text, type: string}, {name: note_id, type: ref, to: Note}]\n"+
		"collections:\n  note-pages: {entity: Page, scope: {note_id: Note}, operations: [create, read, list]}\n", 1)

// TestArchitectureFromTheRunsInputsAlone proves ST-GEN-INV11 through the stego binary: the architecture view and
// model are derived again with hand-written notes in the service folder, an empty home folder and no network, and
// their bytes do not change; each element of the model names exactly one source of the run.
func TestArchitectureFromTheRunsInputsAlone(t *testing.T) {
	t.Parallel()
	t.Run("ST-GEN-INV11-T The architecture view is the same with or without hand-written notes, network or home folder", func(t *testing.T) {
		s := newSmallService(t)
		// The model has a scoped collection, so a scope_source is checked too (security review sec-96, G2).
		s.write(t, "service.yaml", scopedDeclaration)
		schema := s.read(t, runtimeSchemaPath)
		const page = "definition page {\n\trelation owner: user\n"
		if !strings.Contains(schema, page) {
			t.Fatalf("the schema has no definition of page:\n%s", schema)
		}
		s.write(t, runtimeSchemaPath, strings.Replace(schema, page, "definition page {\n\trelation note: note\n\trelation owner: user\n", 1))
		s.must(t, "apply")
		first := map[string]string{}
		for _, name := range architectureFiles {
			first[name] = s.read(t, name)
		}
		writeFile(t, s.service, "README.md", otherComponentNotes, 0o644)
		if err := os.MkdirAll(filepath.Join(s.service, "docs"), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(s.service, "docs"), "architecture.md", otherComponentNotes, 0o644)
		// The view and the model are taken away, so apply derives them again from the run's inputs.
		for _, name := range architectureFiles {
			if err := os.Remove(filepath.Join(s.service, name)); err != nil {
				t.Fatal(err)
			}
		}
		home := t.TempDir()
		_, events := offline(t, s.service, serviceEnv(s, "HOME="+home), "apply")
		for _, event := range events {
			if strings.Contains(event, "AF_INET") || strings.Contains(event, "AF_NETLINK") {
				t.Errorf("apply opened a network socket: %s", event)
			}
		}
		for _, name := range architectureFiles {
			if again := s.read(t, name); again != first[name] {
				t.Errorf("%s changed when derived again with notes, an empty home folder and no network", name)
			}
			for _, word := range []string{"PaymentsGateway", "MongoNotesStore", "LegacyLedger"} {
				if strings.Contains(s.read(t, name), word) {
					t.Errorf("%s holds %s of the hand-written notes", name, word)
				}
			}
		}
		if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
			t.Errorf("apply wrote to the home folder: %v %v", entries, err)
		}

		var declared any
		if err := yaml.Unmarshal([]byte(s.read(t, "service.yaml")), &declared); err != nil {
			t.Fatal(err)
		}
		parts, err := registry.Load(s.registry)
		if err != nil {
			t.Fatal(err)
		}
		var model any
		if err := json.Unmarshal([]byte(first[architectureFiles[1]]), &model); err != nil {
			t.Fatal(err)
		}
		kinds := map[string]int{}
		for _, fault := range modelSourceFaults(model, declared, parts, specificationIDs(t), kinds) {
			t.Error(fault)
		}
		if kinds["key scope_source"] == 0 {
			t.Errorf("the model of the scoped collection names no scope_source, so the check of it proves nothing: %v", kinds)
		}
		for _, kind := range []string{"declaration", "registry", "default", "rule"} {
			if kinds[kind] == 0 {
				t.Errorf("the model names no source of the kind %s, so the check of that kind proves nothing: %v", kind, kinds)
			}
		}

		// The rule check of the model holds a default and a rule to the form of a record ID, so neither can carry
		// free text.
		for _, kind := range []string{"default", "rule"} {
			model := first[architectureFiles[1]]
			start := strings.Index(model, `"`+kind+`": "ST-`)
			if start < 0 {
				t.Fatalf("the model holds no %s source", kind)
			}
			value := start + len(`"`+kind+`": "`)
			end := value + strings.Index(model[value:], `"`)
			edited := model[:start] + `"` + kind + `": "the notes of README.md say so` + model[end:]
			if err := compiler.ValidateArchitecture([]byte(edited)); err == nil || !strings.Contains(err.Error(), "the "+kind+" of a source") || !strings.Contains(err.Error(), "free text") {
				t.Errorf("a model whose %s source is free text is not refused by the rule check: %v", kind, err)
			}
		}
	})
}

// specificationIDs gives the ID of each record of the specification in data/.
func specificationIDs(t *testing.T) map[string]bool {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "..", "data", "*.jsonl"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no records of the specification: %v", err)
	}
	ids := map[string]bool{}
	for _, file := range files {
		data, err := os.Open(file)
		if err != nil {
			t.Fatal(err)
		}
		lines := bufio.NewScanner(data)
		lines.Buffer(make([]byte, 0, 1<<20), 1<<24)
		for lines.Scan() {
			var record struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(lines.Bytes(), &record) == nil && record.ID != "" {
				ids[record.ID] = true
			}
		}
		data.Close()
		if err := lines.Err(); err != nil {
			t.Fatal(err)
		}
	}
	return ids
}

// modelSourceFaults walks the model and names each source that is not exactly one source of the run: a declaration
// path that the declaration holds, a registry part of the run at its version, the wiring, or a default rule or fixed
// rule of STEGO that is a record of the specification. It counts the sources of each kind in kinds, and those of each key as "key <key>".
func modelSourceFaults(node, declared any, parts *registry.Registry, ids map[string]bool, kinds map[string]int) []string {
	var faults []string
	switch value := node.(type) {
	case []any:
		for _, item := range value {
			faults = append(faults, modelSourceFaults(item, declared, parts, ids, kinds)...)
		}
	case map[string]any:
		for key, item := range value {
			// A source is the value of the key source or of a key <name>_source, such as scope_source.
			if source, isSource := item.(map[string]any); isSource && (key == "source" || strings.HasSuffix(key, "_source")) {
				kinds["key "+key]++
				faults = append(faults, sourceFault(source, declared, parts, ids, kinds)...)
				continue
			}
			faults = append(faults, modelSourceFaults(item, declared, parts, ids, kinds)...)
		}
	}
	return faults
}

// sourceFault checks one source of the model.
func sourceFault(source map[string]any, declared any, parts *registry.Registry, ids map[string]bool, kinds map[string]int) []string {
	if len(source) != 1 {
		return []string{"a source does not name exactly one kind: " + describeSource(source)}
	}
	for kind, value := range source {
		kinds[kind]++
		text, _ := value.(string)
		switch kind {
		case "declaration":
			if !declarationHolds(declared, text) {
				return []string{"the declaration does not hold the path of a source: " + describeSource(source)}
			}
		case "default", "rule":
			if !ids[text] {
				return []string{"the " + kind + " of a source is not a record of the specification: " + describeSource(source)}
			}
		case "wiring":
			if text == "" {
				return []string{"a wiring source is empty"}
			}
		case "registry":
			part, _ := value.(map[string]any)
			name, _ := part["name"].(string)
			version, _ := part["version"].(string)
			if found, ok := registryVersion(parts, part["part"], name); !ok || found != version {
				return []string{"a registry source is not a part of the run at its version: " + describeSource(source)}
			}
		default:
			return []string{"a source of an unknown kind: " + describeSource(source)}
		}
	}
	return nil
}

// registryVersion gives the version of a registry part of the run by its kind and name.
func registryVersion(parts *registry.Registry, kind any, name string) (string, bool) {
	switch kind {
	case "archetype":
		if archetype, ok := parts.Archetypes()[name]; ok {
			return archetype.Version, true
		}
	case "component":
		if component, ok := parts.Components()[name]; ok {
			return component.Version, true
		}
	case "mixin":
		if mixin, ok := parts.Mixins()[name]; ok {
			return mixin.Version, true
		}
	}
	return "", false
}

// declarationHolds reports whether the declaration holds the path, such as collections.notes.operations[0].
func declarationHolds(declared any, path string) bool {
	if path == "" {
		return false
	}
	node := declared
	for _, segment := range strings.Split(path, ".") {
		name, indexes, _ := strings.Cut(segment, "[")
		if name != "" {
			fields, isMap := node.(map[string]any)
			if !isMap {
				return false
			}
			field, found := fields[name]
			if !found {
				return false
			}
			node = field
		}
		for indexes != "" {
			index, rest, closed := strings.Cut(indexes, "]")
			position, err := strconv.Atoi(index)
			items, isList := node.([]any)
			if !closed || err != nil || !isList || position < 0 || position >= len(items) {
				return false
			}
			node = items[position]
			indexes = strings.TrimPrefix(rest, "[")
		}
	}
	return true
}

// describeSource gives a source as JSON for a message.
func describeSource(source map[string]any) string {
	data, _ := json.Marshal(source)
	return string(data)
}
