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
var namedMaps = []string{"collections", "collections.rate_limits", "entities.references", "entities.shares", "tenancy.members.roles"}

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
					below := slices.ContainsFunc(refused.parts, func(whole string) bool { return part == whole || strings.HasPrefix(part, whole+".") })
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

// partAnswer states what answers a part that the changes of TestDeclarationParts do not show: in the sample project,
// the text from becomes to. The plan then gives the refusal, or other files when refusal is empty.
type partAnswer struct {
	part, project, from, to, refusal string
}

var partAnswers = []partAnswer{
	{part: "base_path", project: "shop", from: "base_path: /api/shop/v1", to: "base_path: /api/store/v1"},
	{part: "api_version", project: "folders", from: "\napi_version: 5.2.0", to: "\napi_version: 5.3.0"},
	{part: "earlier_versions.version", project: "folders", from: "{version: 3, ", to: "{version: 4, "},
	{part: "earlier_versions.api_version", project: "folders", from: "api_version: 2.4.1", to: "api_version: 2.5.0"},
	{part: "collections.old_operations.name", project: "folders", from: "{name: delete, last_version: 2}", to: "{name: activity, last_version: 2}"},
	{part: "collections.old_patchable.name", project: "folders", from: "{name: color, last_version: 1}", to: "{name: fax, last_version: 1}"},
	{part: "entities.fields.old_names.last_version", project: "albums", from: "heading, last_version: 3", to: "heading, last_version: 2"},
	{part: "entities.old_names.last_version", project: "albums", from: "Track, last_version: 3", to: "Track, last_version: 2"},
	{part: "tenancy.members.permission", project: "albums", from: "    permission: manage_members", to: "    permission: see_members"},
	{part: "tenancy.members.admin_given_by", project: "albums", from: "admin_given_by: manage_admins", to: "admin_given_by: name_admins"},
	{part: "commands.files.members", project: "albums", from: "members: [clips.sound]", to: "members: [clips.name]"},
	{part: "workers.lists.filter.now", project: "inventory", from: "value: fulfilled}\n          - {field: due, op: less_than, now: true}", to: "value: fulfilled}\n          - {field: due, op: less_than, param: before}"},
	{part: "subscriptions.source", project: "wallets", from: "source: orders\n    events: [orders.order.created]", to: "source: sales\n    events: [sales.order.created]"},
	{part: "subscriptions.events", project: "wallets", from: "events: [orders.order.created]", to: "events: [orders.order.created, orders.order.updated]"},
	{part: "subscriptions.name", project: "wallets", from: "name: order-feed\n", to: "name: order-news\n", refusal: "[subscription-consumer]"},
	{part: "commands.lists.filter.now", project: "inventory", from: "entity: Order\n        filter:\n          - {field: due, op: less_than, now: true}", to: "entity: Order\n        filter:\n          - {field: due, op: less_than, param: before}"},
	{part: "invariants.parent", project: "shop", from: "parent: Shelf.space", to: "parent: Shelf.rank"},
	{part: "entities.fields.to", project: "shop", from: "type: ref, to: Shelf", to: "type: ref, to: Box", refusal: "[entity-references]"},
	{part: "entities.fields.compare_only", project: "wallets", from: "compare_only: true, writable: create, attempts: {limit: 5, unlock_after: 24h}", to: "writable: create", refusal: "[resets-attempts]"},
	{part: "entities.fields.attempts", project: "wallets", from: "attempts: {limit: 5, unlock_after: 24h}", to: "attempts: {limit: 6, unlock_after: 12h}"},
	{part: "entities.relationships.subject_field", project: "shop", from: "subject_field: keeper,", to: "subject_field: hall,"},
	{part: "entities.relationships.subject_source", project: "wallets", from: "subject_source: caller, subject_type: user", to: "subject_source: field, subject_field: name, subject_type: user", refusal: "(ST-SUP-Q118)"},
	{part: "tenancy.guests", project: "guests", from: "max_guests: 900", to: "max_guests: 800"},
	{part: "tenancy.guests.permission", project: "guests", from: "permission: see_guests", to: "permission: see_partners"},
	{part: "entities.shares", project: "guests", from: "reader: {given_by: manage}", to: "reader: {given_by: none}"},
	{part: "entities.shares.given_by", project: "guests", from: "partner: {given_by: manage}", to: "partner: {given_by: none}"},
	{part: "entities.trash", project: "records", from: "trash: {keep_for: 30d}", to: "trash: {keep_for: 10d}"},
	{part: "entities.archive", project: "records", from: "    archive: true\n", to: "", refusal: "[entity-marks]"},
	{part: "entities.references.within", project: "shop", from: "within: none", to: "within: room_id", refusal: "[reference-within]"},
	{part: "entities.events.pii_reasons", project: "wallets", from: "      pii_reasons: {email: the ledger sends each customer a receipt}\n", to: "", refusal: "[event-fields]"},
	{part: "tenancy.provisioning.provision", project: "shop", from: "provision: provision", to: "provision: close"},
	{part: "tenancy.provisioning.retire", project: "shop", from: "retire: retire", to: "retire: close"},
	{part: "commands.effects.destination", project: "inventory", from: "{name: pick, id: fulfill, destination: picking}\n    refusals", to: "{name: pick, id: fulfill, destination: packing}\n    refusals", refusal: "[command-effect]"},
	{part: "commands.lists.filter", project: "inventory", from: "          - {field: warehouse_id, op: equals, param: warehouse_id}\n", to: "          - {field: warehouse_id, op: equals, param: warehouse_id}\n          - {field: quantity, op: greater_than, value: 0}\n"},
	{part: "commands.lists.filter.op", project: "inventory", from: "{field: warehouse_id, op: equals, param: warehouse_id}", to: "{field: sku, op: not_equals, param: warehouse_id}"},
	{part: "commands.lists.filter.field", project: "inventory", from: "{field: warehouse_id, op: equals, param: warehouse_id}", to: "{field: sku, op: equals, param: warehouse_id}"},
	{part: "commands.lists.filter.value", project: "inventory", from: "          - {field: warehouse_id, op: equals, param: warehouse_id}\n", to: "          - {field: quantity, op: greater_than, value: 7}\n"},
	{part: "observations.value", project: "inventory", from: `"wait: ms"`, to: `"wait: s"`},
	{part: "observations.emitted_by", project: "inventory", from: "emitted_by: [low-stock-scan]", to: "emitted_by: [low-stock-scan, ship-orders]"},
	{part: "observations.counts", project: "inventory", from: "    counts: committed\n", to: "    counts: attempt\n"},
	{part: "workers.trigger", project: "wallets", from: "every 1h", to: "every 2h"},
	{part: "workers.reads", project: "wallets", from: "reads: [Wallet]", to: "reads: [Wallet, Customer]", refusal: "[worker-authorization]"},
	{part: "workers.lists.filter", project: "wallets", from: "          - {field: balance, op: greater_than, value: 0}\n", to: "          - {field: balance, op: greater_than, value: 0}\n          - {field: label, op: not_equals, value: old}\n"},
	{part: "workers.lists.filter.field", project: "inventory", from: "{field: quantity, op: less_than, value: 10}", to: "{field: reserved, op: less_than, value: 10}"},
	{part: "invariants.by", project: "shop", from: "by: [shelf_id]", to: "by: [shelf_id, label]"},
	{part: "invariants.on", project: "shop", from: "on: Box, by: [shelf_id], where: state = 'open'", to: "on: Shelf, by: [hall], where: rank = 1"},
	{part: "invariants.range", project: "shop", from: "invariants:\n", to: "invariants:\n  - {name: no_overlap, kind: no_overlap, on: Shelf, range: 'opens, closes', by: [hall]}\n", refusal: "ST-STD-TXN-R17"},
	{part: "schema_changes.conversion", project: "changes", from: "conversion: text_to_int64", to: "conversion: text_to_integer", refusal: "[schema-change-value]"},
	{part: "schema_changes.definition", project: "changes", from: "max_length 64", to: "max_length 65"},
	{part: "schema_changes.relation", project: "changes", from: "relation: approver}\n", to: "relation: owner}\n", refusal: "[schema-change-entity]"},
	{part: "schema_history.phase", project: "changes", from: "  - {change: memo-drop, phase: expand}\n", to: "  - {change: memo-drop, phase: expand}\n  - {change: owner-require, phase: contract}\n"},
	{part: "delivery.argocd.source.path", project: "shop", from: "path: deploy/base", to: "path: deploy/overlays", refusal: "[delivery-stanza]"},
	{part: "delivery.argocd.environments.path", project: "shop", from: `"shop/*.yaml"`, to: `"shops/*.yaml"`},
	{part: "delivery.ci", project: "shop", from: "ci: github-actions", to: "ci: konflux"},
	{part: "idempotency.required_on", project: "shop", from: "[create, patch]", to: "[create]"},
	{part: "idempotency.fingerprint", project: "shop", from: "fingerprint: body", to: "fingerprint: path", refusal: "[idempotency-value]"},
	{part: "tenancy.kind", project: "shop", from: "kind: pooled", to: "kind: single", refusal: "[authorization-tenancy]"},
	{part: "tenancy.reason", project: "shop", from: "kind: pooled", to: "kind: single", refusal: "[default-reason]"},
	{part: "audit.enabled", project: "shop", from: "enabled: true", to: "enabled: false, reason: no one reads it", refusal: "audit off"},
	{part: "audit.reason", project: "shop", from: "enabled: true", to: "enabled: false", refusal: "[default-reason]"},
	{part: "audit.level", project: "shop", from: "level: change", to: "level: metadata"},
	{part: "audit.sink", project: "shop", from: "audit: {", to: "audit: {sink: siem, ", refusal: "is not a port that the declaration binds"},
	{part: "modes", project: "shop", from: "modes: [api, worker, controller]", to: "modes: [api, controller]", refusal: "[mode-needed]"},
	{part: "workers.single", project: "inventory", from: "    single: true\n    lease_ttl: 30s\n", to: "    single: false\n"},
	{part: "declaration_version", project: "shop", from: `declaration_version: "1"`, to: `declaration_version: "2"`, refusal: "[declaration-version]"},
	{part: "experimental_acceptances.accepted_until", project: "shop", from: "accepted_until: 2027-04-30", to: "accepted_until: 2020-01-01", refusal: "[experimental-acceptance]"},
	{part: "experimental_acceptances.reason", project: "shop", from: "reason: a client sends a create again", to: `reason: ""`, refusal: "gives no reason"},
	{part: "fill_modules", project: "wallets", from: "{module: github.com/google/uuid,", to: "{module: not a module,", refusal: "[fill-module-path]"},
	{part: "fill_modules.module", project: "wallets", from: "{module: github.com/google/uuid,", to: "{module: not a module,", refusal: "[fill-module-path]"},
	{part: "entities.permissions", project: "wallets", from: "update: edit, delete: edit}", to: "update: view, delete: edit}"},
	{part: "entities.public_reasons", project: "shop", from: "{create: a new box is decided on edit of its shelf}", to: "{create: anyone may make a box}"},
	{part: "slots.runs_as", project: "shop", from: "runs_as: tenant", to: "runs_as: system", refusal: "[no-bypass]"},
	{part: "slots.relationships_written", project: "shop", from: "    runs_as: tenant\n", to: "    runs_as: tenant\n    relationships_written: [box#shelf]\n"},
	{part: "slots.slot", project: "shop", from: "slot: before_create\n    gate", to: "slot: before_update\n    gate", refusal: "[slot-name]"},
	{part: "slots.audit_annotations", project: "shop", from: "    runs_as: tenant\n", to: "    runs_as: tenant\n    audit_annotations: {policy: boxes}\n", refusal: "[unbuilt-setting]"},
	{part: "controllers", project: "shop", from: "slots:\n  - collection: day-calls\n    slot: before_create\n", to: "controllers:\n  - {name: provisioner, sources: [scan, watch], resync: 10m, replicas: 2, lease_ttl: 15s, tenants: each}\nslots:\n  - collection: day-calls\n    slot: before_create\n", refusal: "[unbuilt-setting]"},
	{part: "controllers.id", project: "shop", from: "slots:\n  - collection: day-calls\n    slot: before_create\n", to: "controllers:\n  - {name: provisioner, id: opener, sources: [scan, watch], resync: 10m, replicas: 2, lease_ttl: 15s, tenants: each}\nslots:\n  - collection: day-calls\n    slot: before_create\n", refusal: "[unbuilt-setting]"},
	{part: "controllers.name", project: "shop", from: "slots:\n  - collection: day-calls\n    slot: before_create\n", to: "controllers:\n  - {name: provisioner, sources: [scan, watch], resync: 10m, replicas: 2, lease_ttl: 15s, tenants: each}\nslots:\n  - collection: day-calls\n    slot: before_create\n", refusal: "[unbuilt-setting]"},
	{part: "controllers.sources", project: "shop", from: "slots:\n  - collection: day-calls\n    slot: before_create\n", to: "controllers:\n  - {name: provisioner, sources: [scan, watch], resync: 10m, replicas: 2, lease_ttl: 15s, tenants: each}\nslots:\n  - collection: day-calls\n    slot: before_create\n", refusal: "[unbuilt-setting]"},
	{part: "controllers.resync", project: "shop", from: "slots:\n  - collection: day-calls\n    slot: before_create\n", to: "controllers:\n  - {name: provisioner, sources: [scan, watch], resync: 10m, replicas: 2, lease_ttl: 15s, tenants: each}\nslots:\n  - collection: day-calls\n    slot: before_create\n", refusal: "[unbuilt-setting]"},
	{part: "controllers.replicas", project: "shop", from: "slots:\n  - collection: day-calls\n    slot: before_create\n", to: "controllers:\n  - {name: provisioner, sources: [scan, watch], resync: 10m, replicas: 2, lease_ttl: 15s, tenants: each}\nslots:\n  - collection: day-calls\n    slot: before_create\n", refusal: "[unbuilt-setting]"},
	{part: "controllers.lease_ttl", project: "shop", from: "slots:\n  - collection: day-calls\n    slot: before_create\n", to: "controllers:\n  - {name: provisioner, sources: [scan, watch], resync: 10m, replicas: 2, lease_ttl: 15s, tenants: each}\nslots:\n  - collection: day-calls\n    slot: before_create\n", refusal: "[unbuilt-setting]"},
	{part: "controllers.tenants", project: "shop", from: "slots:\n  - collection: day-calls\n    slot: before_create\n", to: "controllers:\n  - {name: provisioner, sources: [scan, watch], resync: 10m, replicas: 2, lease_ttl: 15s, tenants: each}\nslots:\n  - collection: day-calls\n    slot: before_create\n", refusal: "[unbuilt-setting]"},
	{part: "entities.fields.unique_when_live", project: "shop", from: "max_length: 10, unique: true", to: "max_length: 10, unique: true, unique_when_live: true", refusal: "[removed-setting]"},
	{part: "entities.fields.computed", project: "shop", from: "      - {name: state, type: enum, values: [open, shut]}\n", to: "      - {name: state, type: enum, values: [open, shut]}\n      - {name: extra, type: string, max_length: 10, computed: true, filled_by: extra-fill}\n", refusal: "[computed-served]"},
	{part: "entities.fields.filled_by", project: "shop", from: "      - {name: state, type: enum, values: [open, shut]}\n", to: "      - {name: state, type: enum, values: [open, shut]}\n      - {name: extra, type: string, max_length: 10, computed: true, filled_by: extra-fill}\n", refusal: "[computed-served]"},
	{part: "entities.fields.unobserved", project: "shop", from: "      - {name: state, type: enum, values: [open, shut]}\n", to: "      - {name: state, type: enum, values: [open, shut]}\n      - {name: extra, type: string, max_length: 10, unobserved: none}\n", refusal: "[removed-setting]"},
	{part: "entities.fields.deleting", project: "shop", from: "      - {name: state, type: enum, values: [open, shut]}\n", to: "      - {name: state, type: enum, values: [open, shut]}\n      - {name: extra, type: string, max_length: 10, deleting: gone}\n", refusal: "[removed-setting]"},
	{part: "entities.fields.currency", project: "shop", from: "      - {name: state, type: enum, values: [open, shut]}\n", to: "      - {name: state, type: enum, values: [open, shut]}\n      - {name: price, type: money, currency: EUR}\n", refusal: "does not serve yet"},
	{part: "collections.concurrency", project: "shop", from: "upsert_key: [shelf_id, label]}", to: "upsert_key: [shelf_id, label], concurrency: optimistic}", refusal: "[concurrency]"},
	{part: "entities.versioned", project: "shop", from: "  - name: Box\n", to: "  - name: Box\n    versioned: true\n", refusal: "[removed-setting]"},
	{part: "entities.generation_fields", project: "shop", from: "  - name: Box\n", to: "  - name: Box\n    generation_fields: [label]\n", refusal: "[removed-setting]"},
	{part: "entities.observations", project: "shop", from: "  - name: Box\n", to: "  - name: Box\n    observations: {ready: [label]}\n", refusal: "[removed-setting]"},
	{part: "entities.conditions", project: "shop", from: "  - name: Box\n", to: "  - name: Box\n    conditions: {ready: [label]}\n", refusal: "[removed-setting]"},
	{part: "entities.cleanup_targets", project: "shop", from: "  - name: Box\n", to: "  - name: Box\n    cleanup_targets: {bucket: label}\n", refusal: "[removed-setting]"},
	{part: "entities.cleanup_owners", project: "shop", from: "  - name: Box\n", to: "  - name: Box\n    cleanup_owners: [bucket]\n", refusal: "[removed-setting]"},
	{part: "entities.tenant", project: "shop", from: "  - name: Shelf\n", to: "  - name: Shelf\n    tenant: shared\n", refusal: "a command writes only entities that a tenant owns"},
	{part: "entities.context_fields", project: "shop", from: "  - name: Box\n", to: "  - name: Box\n    context_fields: [request.ip]\n", refusal: "[unbuilt-setting]"},
	{part: "entities.kind", project: "shop", from: "  - name: Box\n", to: "  - name: Box\n    kind: ledger\n", refusal: "[ledger-operation]"},
	{part: "commands.creates_with_children", project: "inventory", from: "    waits_for_own_writes: true\n", to: "    waits_for_own_writes: true\n    creates_with_children: true\n", refusal: "[creates-with-children]"},
	{part: "queries.creates_with_children", project: "inventory", from: "    route: GET /open-orders\n", to: "    route: GET /open-orders\n    creates_with_children: true\n", refusal: "[creates-with-children]"},
	{part: "workers.creates_with_children", project: "inventory", from: "    fill: ship-orders\n", to: "    fill: ship-orders\n    creates_with_children: true\n", refusal: "[creates-with-children]"},
	{part: "workers.lists.filter.parent", project: "inventory", from: "{field: quantity, op: less_than, value: 10}", to: "{field: warehouse_id, op: equals, parent: true}", refusal: "a parent term fits only a list of a child entity"},
	{part: "authorization.system_subject_type", project: "shop", from: "subject_from_identity: user}", to: "subject_from_identity: user, system_subject_type: user}", refusal: "[no-bypass]"},
	{part: "component_namespaces", project: "shop", from: "mixins:", to: "component_namespaces: {postgres-adapter: internal/store}\nmixins:"},
}

// refusedProjects are the samples that the plan refuses whole, with the parts whose use it refuses, each of which
// answers each part below it, and the refusal.
var refusedProjects = map[string]struct {
	parts   []string
	refusal string
}{
	"ledger": {[]string{"entities.ledger"}, "the service does not mount the ledger component yet"},
}

// partNotes are the parts that change no generated file, because only a reader or another check reads them, with who
// does.
var partNotes = map[string]string{
	"api_breaks":                            "the check of the API against the base, in stego compat and stego plan --base",
	"api_breaks.field":                      "the check of the API against the base, in stego compat and stego plan --base",
	"api_breaks.operation":                  "the check of the API against the base, in stego compat and stego plan --base",
	"api_breaks.parameter":                  "the check of the API against the base, in stego compat and stego plan --base",
	"api_breaks.reason":                     "the check of the API against the base, in stego compat and stego plan --base",
	"fill_modules.reason":                   "the reviewer of the declaration",
	"collections.rate_limits.reason":        "the reader of the warnings of stego validate",
	"commands.rate_limit.reason":            "the reader of the warnings of stego validate",
	"queries.rate_limit.reason":             "the reader of the warnings of stego validate",
	"tenancy.members.recent_sign_in.reason": "the reviewer of the declaration",
	"tenancy.guests.recent_sign_in.reason":  "the reviewer of the declaration",
	"rate_limits.reason":                    "the reader of the warnings of stego validate",
}

// partRules are the parts that a declaration needs where it can hold them, each with the text of the refusal of a
// sample without it. The output shows such a part only together with others.
var partRules = map[string]string{
	"tenancy.members.roles":                        "[tenant-members]",
	"entities.fields.scan.provider":                "[file-field]",
	"entities.fields.scan.too_large":               "[file-field]",
	"files":                                        "[file-field]",
	"files.object_storage":                         "[file-field]",
	"collections.rate_limits.unlimited":            "[rate-limits]",
	"commands.rate_limit.unlimited":                "[rate-limits]",
	"queries.rate_limit.unlimited":                 "[rate-limits]",
	"tenancy.provisioning.self_service":            "[tenant-provisioning]",
	"tenancy.provisioning.self_service.permission": "[tenant-self-service]",
	"commands.method":                              "[grpc-method-unserved]",
	"queries.method":                               "[grpc-method-unserved]",
	"invariants.kind":                              "[declared-invariant]",
	"kind":                                         "missing required field: kind",
	"archetype":                                    "[archetype]",
	"language":                                     "[language]",
	"entities":                                     "[collection-entity]",
	"entities.name":                                "[name-form]",
	"entities.relationships.relation":              "[relationship]",
	"entities.relationships.subject_type":          "[relationship]",
	"entities.references":                          "[entity-references]",
	"entities.references.relation":                 "[entity-references]",
	"entities.tree":                                "[collection-tree]",
	"entities.tree.parent":                         "[entity-tree]",
	"entities.dropped_by":                          "[schema-change-entity]",
	"collections.id":                               "[fill-collection]",
	"mixins":                                       "[event-fields]",
	"overrides":                                    "[generator-input]",
	"tenancy.key":                                  "[tenancy-key]",
	"tenancy.provisioning.resource_type":           "[tenant-provisioning]",
	"tenancy.provisioning.admin":                   "[tenant-provisioning]",
	"audit":                                        "[generator-input]",
	"commands.name":                                "[command-name]",
	"commands.resource_member":                     "[command-authorization]",
	"commands.lists.entity":                        "[command-list]",
	"commands.lists.filter.parent":                 "[command-list]",
	"queries.resource_type":                        "[query-authorization]",
	"queries.permission":                           "[query-authorization]",
	"queries.resource_member":                      "[generator-input]",
	"queries.refusals.status":                      "[operation-refusal]",
	"workers.name":                                 "[worker-name]",
	"workers.resource_type":                        "[worker-authorization]",
	"workers.effects.destination":                  "[worker-effect]",
	"workers.lists.entity":                         "[worker-list]",
	"schema_changes":                               "[schema-step]",
	"schema_changes.id":                            "[schema-change-kind]",
	"schema_changes.kind":                          "[schema-change-kind]",
	"schema_changes.entity":                        "[schema-change-entity]",
	"schema_changes.from":                          "[schema-change-kind]",
	"schema_changes.inverse_conversion":            "[schema-change-kind]",
	"schema_history":                               "[schema-step]",
	"schema_history.change":                        "[schema-step]",
	"authorization":                                "[tenant-provisioning]",
	"authorization.provider":                       "[authorization-setting]",
	"authorization.schema_path":                    "[authorization-setting]",
	"authorization.subject_from_identity":          "[authorization-setting]",
	"experimental_acceptances":                     "[experimental-acceptance]",
	"experimental_acceptances.component":           "[experimental-acceptance]",
	"delivery.argocd.source":                       "[delivery-stanza]",
	"delivery.argocd.environments":                 "[delivery-stanza]",
}
