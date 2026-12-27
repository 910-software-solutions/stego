package main

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/910-software-solutions/stego/internal/compiler"
	"github.com/910-software-solutions/stego/internal/types"
)

// partsID is the test of the parts of a declaration, with the ID of its record.
const partsID = "ST-STD-TXN-R17-T05 Each part that a declaration can hold reaches the output or is answered by a refusal"

// declarationParts gives the path of every key that a declaration can hold, such as commands.refusals.code, from the
// types that service.yaml is read into, so a new field of a type is a new path. The keys of a map that the author
// names, such as a collection or a reference, are not in the path.
func declarationParts() []string {
	var parts []string
	var walk func(prefix string, t reflect.Type)
	walk = func(prefix string, t reflect.Type) {
		for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Map {
			t = t.Elem()
		}
		if t.Kind() != reflect.Struct {
			return
		}
		for i := range t.NumField() {
			field := t.Field(i)
			name, options, _ := strings.Cut(field.Tag.Get("yaml"), ",")
			switch {
			case t == reflect.TypeFor[types.ServiceDeclaration]() && field.Name == "Collections":
				// ServiceDeclaration reads the named map of the collections itself.
				name = "collections"
			case slices.Contains(strings.Split(options, ","), "inline"):
				walk(prefix, field.Type)
				continue
			case name == "" || name == "-":
				continue
			}
			parts = append(parts, prefix+name)
			walk(prefix+name+".", field.Type)
		}
	}
	walk("", reflect.TypeFor[types.ServiceDeclaration]())
	return parts
}

// namedMaps are the parts whose keys the author names.
var namedMaps = []string{"collections", "collections.rate_limits", "entities.references"}

// partPlace is one value of a part in a declaration: the item at of the mapping node.
type partPlace struct {
	mapping *yaml.Node
	at      int
}

func (p partPlace) value() *yaml.Node { return p.mapping.Content[p.at] }

// placesOf gives each value of the part in the declaration.
func placesOf(declaration *yaml.Node, part string) []partPlace {
	mappings, prefix := []*yaml.Node{declaration}, ""
	keys := strings.Split(part, ".")
	for i, key := range keys {
		var places []partPlace
		for _, mapping := range mappings {
			for at := 1; mapping.Kind == yaml.MappingNode && at < len(mapping.Content); at += 2 {
				if mapping.Content[at-1].Value == key {
					places = append(places, partPlace{mapping, at})
				}
			}
		}
		if i == len(keys)-1 {
			return places
		}
		prefix += key
		mappings = nil
		for _, place := range places {
			value := place.value()
			switch {
			case value.Kind == yaml.SequenceNode:
				mappings = append(mappings, value.Content...)
			case slices.Contains(namedMaps, prefix):
				for at := 1; at < len(value.Content); at += 2 {
					mappings = append(mappings, value.Content[at])
				}
			default:
				mappings = append(mappings, value)
			}
		}
		prefix += "."
	}
	return nil
}

// partChanges calls try with the declaration changed at the place, one change at a time, until try gives true: the
// part taken away, the last item of a list taken away, another value, and each other value that the declaration
// holds for the part. The declaration is as before after each change.
func partChanges(place partPlace, all []partPlace, try func(change string) bool) bool {
	content, value := place.mapping.Content, place.value()
	place.mapping.Content = append(slices.Clone(content[:place.at-1]), content[place.at+1:]...)
	done := try("without it")
	place.mapping.Content = content
	if done {
		return true
	}
	if value.Kind == yaml.SequenceNode && len(value.Content) > 1 {
		items := value.Content
		value.Content = items[:len(items)-1]
		done := try("without its last item")
		value.Content = items
		if done {
			return true
		}
	}
	if value.Kind != yaml.ScalarNode {
		return false
	}
	old := value.Value
	defer func() { value.Value = old }()
	switch value.Tag {
	case "!!bool":
		value.Value = fmt.Sprint(old != "true")
	case "!!int", "!!float":
		value.Value = "1" + old
	default:
		value.Value = old + "x"
	}
	if try("with the value " + value.Value) {
		return true
	}
	if value.Tag == "!!str" && old != "" && old[0] >= '0' && old[0] <= '9' {
		// A number with a unit, such as 48h, 20GiB or 5/s.
		value.Value = "1" + old
		if try("with the value " + value.Value) {
			return true
		}
	}
	tried := []string{old}
	for _, other := range all {
		if v := other.value(); v.Kind == yaml.ScalarNode && other.mapping != place.mapping && !slices.Contains(tried, v.Value) {
			value.Value = v.Value
			tried = append(tried, v.Value)
			if try("with the value " + value.Value) {
				return true
			}
		}
	}
	return false
}

// partsProject is a service of testdata/declaration-parts in a folder of its own, which the test plans in process.
type partsProject struct {
	name  string
	dir   string
	input compiler.ReconcilerInput
	text  string
	files map[string]string
}

// digest is a digest or a commit in a generated file: the digest of the declaration is in some files, so any change
// of the declaration changes it, also one that no component answers.
var digest = regexp.MustCompile(`[0-9a-f]{40,64}`)

// newPartsProject copies the project and writes the fill.yaml of each fill that its declaration names.
func newPartsProject(t *testing.T, name string) *partsProject {
	t.Helper()
	_, source, _, _ := runtime.Caller(0)
	p := &partsProject{name: name, dir: serviceFolder(t)}
	if err := os.CopyFS(p.dir, os.DirFS(filepath.Join(filepath.Dir(source), "testdata/declaration-parts", name))); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(p.dir, "service.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	p.text = string(data)
	var service types.ServiceDeclaration
	if err := yaml.Unmarshal(data, &service); err != nil {
		t.Fatal(err)
	}
	fill := func(slot, collection string, names ...string) {
		for _, name := range names {
			pmWrite(t, p.dir, "fills/"+name+"/fill.yaml", "kind: fill\nname: "+name+"\nimplements: "+slot+"\n"+collection)
			pmWrite(t, p.dir, "fills/"+name+"/fill.go", "package fill\n")
		}
	}
	for _, command := range service.Commands {
		fill("command.command", "", command.Fill...)
	}
	for _, query := range service.Queries {
		fill("query.query", "", query.Fill...)
	}
	for _, worker := range service.Workers {
		fill("worker.worker", "", worker.Fill...)
	}
	for _, slot := range service.Slots {
		fill("rest-api."+slot.Slot, "collection: "+slot.Collection+"\n", slices.Concat(slot.Gate, slot.Chain, slot.FanOut)...)
	}
	settings := map[string]string{"STEGO_REGISTRY": shippedRegistry(t), "STEGO_MODULE": "example.com/parts", "STEGO_GO_VERSION": "1.26.12"}
	p.input, err = reconcilerInputWith(p.dir, func(key string) string { return settings[key] })
	if err != nil {
		t.Fatal(err)
	}
	// The fills hold no code and no evidence; the test is about the declaration.
	p.input.QualifyFills = nil
	return p
}

// plan gives the files that stego apply would write for the declaration, with each digest masked. It leaves out the
// architecture pages, which describe the declaration: a part that only they hold does nothing.
func (p *partsProject) plan(t *testing.T, declaration string) (map[string]string, error) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(p.dir, "service.yaml"), []byte(declaration), 0o600); err != nil {
		t.Fatal(err)
	}
	plan, err := compiler.Reconcile(p.input)
	if err != nil {
		return nil, err
	}
	files := map[string]string{}
	for _, file := range plan.GeneratedFiles {
		if !strings.HasPrefix(file.Path, "architecture/") {
			files[file.Path] = digest.ReplaceAllString(string(file.Bytes()), "<digest>")
		}
	}
	// The lines that the plan says besides its files, such as that it writes no CI file.
	files["the notes of the plan"] = strings.Join(plan.Notes, "\n")
	return files, nil
}

// TestDeclarationParts changes each part of the sample declarations, one at a time, and plans the service. A part is
// answered when one of these holds:
//
//   - one change of it that the plan accepts changes a generated file other than the architecture pages;
//   - partAnswers states a change of a sample declaration for it, with the changed output or the refusal;
//   - partNotes states who reads it, because it only gives a reason;
//   - partRules states the refusal of a declaration without it: the part is required.
//
// Every other part fails the test: a part that the plan accepts and drops, and a part that no sample holds. So a new
// key of a declaration type fails here until a sample declares it and something answers it.
func TestDeclarationParts(t *testing.T) {
	if testing.Short() {
		t.Skip("plans each sample service some hundred times")
	}
	t.Parallel()
	_, source, _, _ := runtime.Caller(0)
	entries, err := os.ReadDir(filepath.Join(filepath.Dir(source), "testdata/declaration-parts"))
	if err != nil {
		t.Fatal(err)
	}
	parts := declarationParts()
	// found holds what the changes of a part gave: the output, or else each refusal and each silent change.
	type outcome struct {
		output   bool
		refusals []string
		silent   []string
	}
	var mu sync.Mutex
	found := map[string]*outcome{}
	stated := map[string]bool{}
	for _, part := range parts {
		found[part] = &outcome{}
	}
	for _, answer := range partAnswers {
		stated[answer.part] = true
	}
	var group sync.WaitGroup
	for _, entry := range entries {
		group.Go(func() {
			p := newPartsProject(t, entry.Name())
			var document yaml.Node
			if err := yaml.Unmarshal([]byte(p.text), &document); err != nil {
				t.Error(err)
				return
			}
			marshal := func() string {
				text, err := yaml.Marshal(&document)
				if err != nil {
					t.Error(err)
				}
				return string(text)
			}
			files, err := p.plan(t, marshal())
			if refused, whole := refusedProjects[p.name]; whole {
				if err == nil || !strings.Contains(err.Error(), refused.refusal) {
					t.Errorf("the plan of %s gave %v, want the refusal %q", p.name, err, refused.refusal)
				}
				for _, part := range parts {
					below := part == refused.part || strings.HasPrefix(part, refused.part+".")
					if below && len(placesOf(document.Content[0], part)) > 0 {
						mu.Lock()
						found[part].output = true
						mu.Unlock()
					}
				}
				return
			}
			if err != nil {
				t.Errorf("the plan refuses the sample %s: %v", p.name, err)
				return
			}
			for _, answer := range partAnswers {
				if answer.project == p.name {
					p.answer(t, answer)
				}
			}
			for _, part := range parts {
				places := placesOf(document.Content[0], part)
				for _, place := range places {
					mu.Lock()
					done := found[part].output || stated[part]
					mu.Unlock()
					if done || partChanges(place, places, func(change string) bool {
						changed, err := p.plan(t, marshal())
						mu.Lock()
						defer mu.Unlock()
						switch {
						case err != nil:
							found[part].refusals = append(found[part].refusals, change+" in "+p.name+": "+err.Error())
						case maps.Equal(changed, files):
							found[part].silent = append(found[part].silent, change+" in "+p.name)
						default:
							found[part].output = true
						}
						return found[part].output
					}) {
						break
					}
				}
			}
		})
	}
	group.Wait()
	if t.Failed() {
		return
	}
	t.Run(partsID, func(t *testing.T) {
		for _, part := range slices.Sorted(maps.Keys(partRules)) {
			if found[part] == nil {
				t.Errorf("partRules names %s, which is no part of a declaration", part)
			}
		}
		for part := range stated {
			if found[part] == nil {
				t.Errorf("partAnswers names %s, which is no part of a declaration", part)
			}
		}
		for _, part := range parts {
			rule, required := partRules[part]
			_, noted := partNotes[part]
			o := found[part]
			switch {
			case stated[part] || o.output:
				if required {
					t.Errorf("%s: a change of it changes the output or has its answer in partAnswers; remove it from partRules", part)
				}
			case required:
				if !slices.ContainsFunc(o.refusals, func(refusal string) bool { return strings.Contains(refusal, rule) }) {
					t.Errorf("%s: no change of it is refused by the rule %s:\n%s", part, rule, strings.Join(o.refusals, "\n"))
				}
			case noted && len(o.silent) > 0:
			case len(o.silent) > 0:
				t.Errorf("%s: the plan accepts these changes and writes the same files, so STEGO drops the part in silence: %s.\nLet a component answer it, or refuse it.", part, strings.Join(o.silent, "; "))
			case len(o.refusals) > 0:
				t.Errorf("%s: each change of it is refused, so the test does not see whether it reaches the output. State a change in partAnswers, or, when the part is required and other parts show it, its rule in partRules:\n%s", part, strings.Join(o.refusals, "\n"))
			default:
				t.Errorf("%s: no declaration in testdata/declaration-parts holds it. Add it to one, or state its refusal in partAnswers.", part)
			}
		}
	})
}

// answer plans the sample with the change of the answer, and expects its refusal, or another output.
func (p *partsProject) answer(t *testing.T, answer partAnswer) {
	t.Helper()
	if strings.Count(p.text, answer.from) != 1 {
		t.Errorf("%s: the sample %s holds %q %d times, want once", answer.part, p.name, answer.from, strings.Count(p.text, answer.from))
		return
	}
	changed, err := p.plan(t, strings.Replace(p.text, answer.from, answer.to, 1))
	switch {
	case answer.refusal != "":
		if err == nil || !strings.Contains(err.Error(), answer.refusal) {
			t.Errorf("%s: %s with %q gave %v, want the refusal %q", answer.part, p.name, answer.to, err, answer.refusal)
		}
		return
	case err != nil:
		t.Errorf("%s: %s with %q is refused: %v", answer.part, p.name, answer.to, err)
		return
	}
	files, err := p.plan(t, p.text)
	if err != nil {
		t.Errorf("the plan refuses the sample %s: %v", p.name, err)
		return
	}
	if maps.Equal(changed, files) {
		t.Errorf("%s: %s with %q writes the same files, so the plan accepts the part and drops it", answer.part, p.name, answer.to)
	}
}
