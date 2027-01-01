package types

import (
	"cmp"
	"fmt"
	"iter"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// A service, an entity, a field, a command, a query, a worker and a controller have a permanent ID and a name (ST-DECL-INV125). The ID is what a release of STEGO first
// called the thing: the table, the column, the schema history, the seal of a stored secret, the queue and the lease of a
// worker, the audit and the generated API go by it. The name is what the author calls the thing now. A declaration that states no id has the name as the ID, and an
// author who changes the name keeps the ID with id: <the first name>.
//
// In a declaration that was read, Name is the ID, and so is each reference: generation and every check that compares
// two versions read one text that never changes. Label holds the name that the author wrote, only when it is not the
// ID, and only a message to a person and MarshalYAML read it. The author writes the name in each reference, and the ID
// in schema_changes and in the settings of a component.

// The forms of the names of a service, an entity, a field and an action (ST-DECL-INV86), which an ID has too. An
// action is a command, a query, a worker or a controller. The name of a service
// is also the name of its Kubernetes Service, a DNS-1035 label.
var (
	ServiceNameForm = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)
	EntityNameForm  = regexp.MustCompile(`^[A-Z][A-Za-z0-9]{0,62}$`)
	FieldNameForm   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

	ActionNameForm = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
)

// IdentityFault is a fault of an id or of a name that reading found when it resolved the references (ST-DECL-INV126).
// Reading never fails on one: the thing keeps its name as its ID, so the other checks still run, and checking gives
// the fault with the others.
type IdentityFault struct {
	// Kind is service, entity, field, command, query, worker or controller, and Rule the rule of the fault: identity, name-form or identity-reference.
	Kind, Rule, Path, Found string
	Allowed                 []string
	Message                 string
}

// WrittenName gives the name that the author wrote for the service: Label, else Name.
func (sd *ServiceDeclaration) WrittenName() string { return written(sd.Label, sd.Name) }

// WrittenName gives the name that the author wrote for the entity: Label, else Name.
func (e Entity) WrittenName() string { return written(e.Label, e.Name) }

// WrittenName gives the name that the author wrote for the field: Label, else Name.
func (f Field) WrittenName() string { return written(f.Label, f.Name) }

// WrittenName gives the name that the author wrote for the command: Label, else Name.
func (c Command) WrittenName() string { return written(c.Label, c.Name) }

// WrittenName gives the name that the author wrote for the query: Label, else Name.
func (q Query) WrittenName() string { return written(q.Label, q.Name) }

// WrittenName gives the name that the author wrote for the worker: Label, else Name.
func (w Worker) WrittenName() string { return written(w.Label, w.Name) }

// WrittenName gives the name that the author wrote for the controller: Label, else Name.
func (c Controller) WrittenName() string { return written(c.Label, c.Name) }

func written(label, name string) string {
	if label != "" {
		return label
	}
	return name
}

// Action is a command, a query, a worker or a controller of a declaration by its identity: Kind is one of these four
// words, ID the permanent ID and Name the name that the author wrote. The four have one scope, because the audit, the
// leases and the relation of a worker hold the ID alone.
type Action struct {
	Kind, ID, Name string
}

// Actions gives the actions of the declaration: the commands, the queries, the workers, then the controllers.
func (sd *ServiceDeclaration) Actions() []Action {
	var out []Action
	sd.eachAction(func(kind, _ string, name, _, label *string) {
		out = append(out, Action{Kind: kind, ID: *name, Name: written(*label, *name)})
	})
	return out
}

// eachAction gives the name, the id and the label of each action in the order of Actions, with its path.
func (sd *ServiceDeclaration) eachAction(do func(kind, path string, name, id, label *string)) {
	for i := range sd.Commands {
		c := &sd.Commands[i]
		do("command", fmt.Sprintf("commands[%d]", i), &c.Name, &c.ID, &c.Label)
	}
	for i := range sd.Queries {
		q := &sd.Queries[i]
		do("query", fmt.Sprintf("queries[%d]", i), &q.Name, &q.ID, &q.Label)
	}
	for i := range sd.Workers {
		w := &sd.Workers[i]
		do("worker", fmt.Sprintf("workers[%d]", i), &w.Name, &w.ID, &w.Label)
	}
	for i := range sd.Controllers {
		c := &sd.Controllers[i]
		do("controller", fmt.Sprintf("controllers[%d]", i), &c.Name, &c.ID, &c.Label)
	}
}

// Renamed is a thing whose name is not its ID: a service, an entity, a field or an action. Service is empty but for
// the service, Field for an entity, and Action, with its Kind, but for an action. Service, Entity, Field and
// Action are names as the author wrote them; EntityID and ID are the IDs.
type Renamed struct {
	Service          string
	Entity, EntityID string
	Field, ID        string
	Kind, Action     string
}

// String gives the name and the ID in one clause, such as "Client.surname has the id last_name".
func (r Renamed) String() string {
	if r.Service != "" {
		return fmt.Sprintf("the service %s has the id %s", r.Service, r.ID)
	}
	if r.Action != "" {
		return fmt.Sprintf("the %s %s has the id %s", r.Kind, r.Action, r.ID)
	}
	if r.Field == "" {
		return fmt.Sprintf("the entity %s has the id %s", r.Entity, r.ID)
	}
	return fmt.Sprintf("the field %s.%s has the id %s", r.Entity, r.Field, r.ID)
}

// Renamed gives the service, each entity, each field and each action of the declaration whose name is not its ID, in
// the order of the declaration, with those of dropped entities.
func (sd *ServiceDeclaration) Renamed() []Renamed {
	var out []Renamed
	if sd.Label != "" {
		out = append(out, Renamed{Service: sd.Label, ID: sd.Name})
	}
	for _, e := range sd.AllEntities() {
		if e.Label != "" {
			out = append(out, Renamed{Entity: e.Label, EntityID: e.Name, ID: e.Name})
		}
		for _, f := range e.Fields {
			if f.Label != "" {
				out = append(out, Renamed{Entity: e.WrittenName(), EntityID: e.Name, Field: f.Label, ID: f.Name})
			}
		}
	}
	for _, o := range sd.Actions() {
		if o.Name != o.ID {
			out = append(out, Renamed{Kind: o.Kind, Action: o.Name, ID: o.ID})
		}
	}
	return out
}

// renamedIn gives the things of Renamed that a message names, so that an author who reads an ID in it
// finds the thing by its name, and one who wrote a name where an ID goes reads the ID. A message that holds both the
// name and the ID needs no such note. A field counts only in a message that names its entity too: a field name is
// often a common word.
func (sd *ServiceDeclaration) renamedIn(message string) []Renamed {
	renamed := sd.Renamed()
	if len(renamed) == 0 {
		return nil
	}
	words := map[string]bool{}
	for _, word := range identityWord.FindAllString(message, -1) {
		words[word] = true
	}
	var out []Renamed
	for _, r := range renamed {
		name := r.Entity
		if kind, own := "service", r.Service; own != "" || r.Action != "" {
			// The name of a service or an action is often a common word, so it counts only in a message on its kind.
			if own == "" {
				kind, own = r.Kind, r.Action
			}
			if in := kebabWords(message); words[kind] && in[r.ID] != in[own] {
				out = append(out, r)
			}
			continue
		}
		if r.Field != "" {
			if !words[r.Entity] && !words[r.EntityID] {
				continue
			}
			name = r.Field
		}
		if words[r.ID] != words[name] {
			out = append(out, r)
		}
	}
	return out
}

var (
	identityWord = regexp.MustCompile(`[A-Za-z][A-Za-z0-9_]*`)
	kebabWord    = regexp.MustCompile(`[a-z][a-z0-9-]*`)
)

func kebabWords(message string) map[string]bool {
	words := map[string]bool{}
	for _, word := range kebabWord.FindAllString(message, -1) {
		words[word] = true
	}
	return words
}

// NoteRenamed gives the message with a note at its end for each renamed thing that the message, or the text beside it,
// names in one way only.
func (sd *ServiceDeclaration) NoteRenamed(message string, beside ...string) string {
	var notes []string
	for _, r := range sd.renamedIn(message + " " + strings.Join(beside, " ")) {
		notes = append(notes, r.String())
	}
	if len(notes) == 0 {
		return message
	}
	return message + " (" + strings.Join(notes, "; ") + ")"
}

// identify gives each thing its ID as Name and the written name as Label, and puts the ID in each reference by name
// (ST-DECL-INV125). It runs on the declaration as read, before the dropped entities are taken apart.
func (sd *ServiceDeclaration) identify() {
	fault := func(f IdentityFault) { sd.IdentityFaults = append(sd.IdentityFaults, f) }
	service := resolveIDs("service", "the declaration", ServiceNameForm, []named{{name: sd.Name, id: sd.ID}}, fault)
	sd.Name, sd.Label = service.order[0], label(sd.Name, service.order[0])
	things := make([]named, len(sd.Entities))
	for i, e := range sd.Entities {
		things[i] = named{name: e.Name, id: e.ID, path: fmt.Sprintf("entities[%d]", i), dropped: e.DroppedBy != ""}
	}
	entities := resolveIDs("entity", "the declaration", EntityNameForm, things, fault)
	own := make([]scope, len(sd.Entities))
	fields := map[string]scope{}
	renamed := entities.renamed()
	for i, e := range sd.Entities {
		things := make([]named, len(e.Fields))
		for j, f := range e.Fields {
			things[j] = named{name: f.Name, id: f.ID, path: fmt.Sprintf("entities[%d].fields[%d]", i, j)}
		}
		own[i] = resolveIDs("field", "the entity "+e.Name, FieldNameForm, things, fault)
		renamed = renamed || own[i].renamed()
		if _, twice := fields[e.Name]; !twice {
			fields[e.Name] = own[i]
		}
	}
	var declared []named
	sd.eachAction(func(kind, path string, name, id, _ *string) {
		declared = append(declared, named{kind: kind, name: *name, id: *id, path: path})
	})
	actions := resolveIDs("action", "the declaration", ActionNameForm, declared, fault)
	if !renamed && !actions.renamed() {
		return
	}
	// resolve gives the ID of a written name. A text that is no name and is the ID of a renamed thing is that thing's
	// ID already, and gets a fault: with two texts for one thing, a later thing that takes the first name would take
	// the reference.
	resolve := func(kind string, in scope, path, text string) string {
		if id, ok := in.ids[text]; ok {
			return id
		}
		if name, ok := in.names[text]; ok {
			fault(IdentityFault{Kind: kind, Rule: "identity-reference", Path: path, Found: text, Allowed: []string{name},
				Message: fmt.Sprintf("%s names the %s %s by its id; a reference takes the name, so write %s", path, kind, text, name)})
		}
		return text
	}
	out := references{
		entity: func(path, name string) string { return resolve("entity", entities, path, name) },
		field:  func(path, entity, name string) string { return resolve("field", fields[entity], path, name) },
		action: func(path, name string) string { return resolve("command, query or worker", actions, path, name) },
		folded: func(entity string) string {
			if name := foldedName(entity, slices.Values(entities.order)); entities.names[name] != "" && !slices.ContainsFunc(sd.Entities, func(e Entity) bool { return strings.EqualFold(e.Name, entity) }) {
				return name // the id of a renamed entity in another case, which resolve refuses
			}
			return foldedName(entity, maps.Keys(entities.ids))
		},
	}.rewrite(*sd)
	for i := range out.Entities {
		e := &out.Entities[i]
		for j := range e.Fields {
			f := &e.Fields[j]
			f.Name, f.Label = own[i].order[j], label(f.Name, own[i].order[j])
		}
		e.Name, e.Label = entities.order[i], label(e.Name, entities.order[i])
	}
	next := 0
	out.eachAction(func(_, _ string, name, _, written *string) {
		*name, *written = actions.order[next], label(*name, actions.order[next])
		next++
	})
	out.IdentityFaults = sd.IdentityFaults
	*sd = out
}

// asWritten gives a copy of the declaration with each thing and each reference by the name that the author wrote, and with each id: the reverse of identify, which MarshalYAML writes.
func (sd ServiceDeclaration) asWritten() ServiceDeclaration {
	if len(sd.Renamed()) == 0 {
		return sd
	}
	sd.Name, sd.Label = sd.WrittenName(), ""
	all := sd.AllEntities()
	entities, fields := map[string]string{}, map[string]map[string]string{}
	for _, e := range all {
		names := map[string]string{}
		for _, f := range e.Fields {
			names[f.Name] = f.WrittenName()
		}
		entities[e.Name], fields[e.Name] = e.WrittenName(), names
	}
	actions := map[string]string{}
	for _, o := range sd.Actions() {
		actions[o.ID] = o.Name
	}
	name := func(in map[string]string, id string) string {
		if n, ok := in[id]; ok {
			return n
		}
		return id
	}
	sd.Entities, sd.Collections = all, sd.AllCollections()
	sd.DroppedEntities, sd.DroppedCollections = nil, nil
	out := references{
		entity: func(_, id string) string { return name(entities, id) },
		field:  func(_, entity, id string) string { return name(fields[entity], id) },
		action: func(_, id string) string { return name(actions, id) },
		folded: func(entity string) string { return foldedName(entity, maps.Keys(entities)) },
	}.rewrite(sd)
	for i := range out.Entities {
		e := &out.Entities[i]
		for j := range e.Fields {
			f := &e.Fields[j]
			f.Name, f.Label = f.WrittenName(), ""
		}
		e.Name, e.Label = e.WrittenName(), ""
	}
	out.eachAction(func(_, _ string, name, _, label *string) {
		*name, *label = written(*label, *name), ""
	})
	return out
}

// label gives the name when it is not the ID, else empty.
func label(name, id string) string {
	if name == id {
		return ""
	}
	return name
}

// named is a thing as the author wrote it. kind is its own kind when its scope holds more than one.
type named struct {
	name, id, path string
	kind           string
	dropped        bool
}

// scope holds the names and the IDs of the entities or the actions of a declaration, or of the fields of an entity: order has the ID
// of each thing in the order of the declaration, ids the ID by the written name, and names the written name by the ID
// of each thing whose name is not its ID.
type scope struct {
	order      []string
	ids, names map[string]string
}

func (s scope) renamed() bool { return len(s.names) > 0 }

// resolveIDs gives the IDs of the things of one scope, and a fault for each id or name that would let one text stand
// for two things (ST-DECL-INV126): an id that has not the form of a name, an id that another thing has, a name that
// two things have, and a name that is the ID of another live thing. A thing with a refused id has its name as its ID.
func resolveIDs(kind, in string, form *regexp.Regexp, things []named, fault func(IdentityFault)) scope {
	out := scope{order: make([]string, len(things)), ids: map[string]string{}, names: map[string]string{}}
	at := func(t named, key string) string { return strings.TrimPrefix(t.path+key, ".") }
	refuse := func(t named, key, found, format string, args ...any) {
		fault(IdentityFault{Kind: cmp.Or(t.kind, kind), Rule: "identity", Path: at(t, key), Found: found, Message: fmt.Sprintf(format, args...)})
	}
	taken := map[string]int{}
	for i, t := range things {
		if t.id == "" || t.id == t.name {
			out.order[i] = t.name
			if _, twice := taken[t.name]; !twice {
				taken[t.name] = i
			}
		}
	}
	scopeKind := kind
	kindOf := func(t named) string { return cmp.Or(t.kind, scopeKind) }
	for i, t := range things {
		if out.order[i] != "" || t.id == "" {
			continue
		}
		out.order[i] = t.name
		kind := kindOf(t)
		other, used := taken[t.id]
		switch {
		case !form.MatchString(t.id):
			refuse(t, ".id", t.id, "the id %q of the %s %s does not match %s; an id has the form of a name, because it is the first name of the %s", t.id, kind, t.name, form, kind)
		case used:
			refuse(t, ".id", t.id, "the %s %s of %s has the id %s, and so has the %s %s; an id stands for one thing, so give %s the id that the base has for it, or no id when it is new", kind, t.name, in, t.id, kindOf(things[other]), things[other].name, t.name)
		default:
			out.order[i], taken[t.id] = t.id, i
			if !form.MatchString(t.name) {
				fault(IdentityFault{Kind: kind, Rule: "name-form", Path: at(t, ".name"), Found: t.name, Allowed: []string{form.String()},
					Message: fmt.Sprintf("the %s name %q does not match %s", kind, t.name, form)})
			}
		}
	}
	for i, t := range things {
		id, kind := out.order[i], kindOf(t)
		if first, twice := out.ids[t.name]; twice {
			if first != id {
				refuse(t, ".name", t.name, "two of %s have the name %s, with the ids %s and %s; a reference by the name could mean each, so give one another name and keep its id", plural(scopeKind, in), t.name, first, id)
			}
			continue
		}
		out.ids[t.name] = id
		if other, used := taken[t.name]; used && other != i && things[other].name != t.name && !things[other].dropped {
			if t.kind != "" {
				refuse(t, ".name", t.name, "the %s %s of %s has the name that is the id of the %s %s; the queue, the leases and the audit mean %s by %s for as long as it is declared, so give this %s another name", kind, t.name, in, kindOf(things[other]), things[other].name, things[other].name, t.name, kind)
				continue
			}
			refuse(t, ".name", t.name, "the %s %s of %s has the name that is the id of %s; schema_changes and the stored data mean %s by %s for as long as it is declared, so give this %s another name; %s is free for a new %s only after a drop of %s", kind, t.name, in, things[other].name, things[other].name, t.name, kind, t.name, kind, things[other].name)
		}
		if id != t.name {
			out.names[id] = t.name
		}
	}
	return out
}

func plural(kind, in string) string {
	switch kind {
	case "entity":
		return "the entities of " + in
	case "action":
		return "the commands, queries, workers and controllers of " + in
	}
	return "the fields of " + in
}

// foldedName gives the one of the names that a text is in another case, as the parent of a sum_limit may be
// (customer.credit_limit), or the text itself when it is a name, or when none or more than one fits.
func foldedName(text string, names iter.Seq[string]) string {
	var found []string
	for name := range names {
		if name == text {
			return text
		}
		if strings.EqualFold(name, text) {
			found = append(found, name)
		}
	}
	if len(found) == 1 {
		return found[0]
	}
	return text
}

// references rewrites each reference to an entity, a field or an action in a declaration. entity, field and action
// give the new text of a reference at a path; field takes the entity by its text before the rewrite. folded gives the entity that the parent
// of a sum_limit names in another case.
type references struct {
	entity func(path, name string) string
	field  func(path, entity, name string) string
	// action takes a slot binding too, collection.slot, which is no action and stays.
	action func(path, name string) string
	folded func(entity string) string
}

// rewrite gives a copy of the declaration with each reference rewritten; it changes no slice or map of the one it
// takes. Every key of the declaration that names an entity, a field or an action is here, and
// TestPermanentIDs fails for a key that nobody marked. schema_changes and schema_history
// hold IDs, and the settings of a component too, so they stay.
func (r references) rewrite(sd ServiceDeclaration) ServiceDeclaration {
	fields := func(path, entity string, in []string) []string {
		return each(path, in, func(path, name string) string { return r.field(path, entity, name) })
	}
	entities := func(path string, in []string) []string { return each(path, in, r.entity) }
	// dotted rewrites Entity.field, or Entity alone.
	dotted := func(path, text string) string {
		entity, field, ok := strings.Cut(text, ".")
		if !ok {
			return r.entity(path, text)
		}
		return r.entity(path, entity) + "." + r.field(path, entity, field)
	}
	lists := func(path string, in []WorkerList) []WorkerList {
		out := slices.Clone(in)
		for i := range out {
			at := fmt.Sprintf("%s.lists[%d]", path, i)
			out[i].Filter = slices.Clone(out[i].Filter)
			for j := range out[i].Filter {
				out[i].Filter[j].Field = r.field(fmt.Sprintf("%s.filter[%d].field", at, j), in[i].Entity, in[i].Filter[j].Field)
			}
			out[i].Entity = r.entity(at+".entity", in[i].Entity)
		}
		return out
	}
	// to gives the entity that a ref field names, before the rewrite.
	source := sd.Entities
	to := func(entity, field string) (string, bool) {
		for _, e := range source {
			if e.Name != entity {
				continue
			}
			for _, f := range e.Fields {
				if f.Name == field && f.Type == FieldTypeRef {
					return f.To, true
				}
			}
		}
		return "", false
	}

	sd.Entities = slices.Clone(source)
	for i := range sd.Entities {
		e, name, path := &sd.Entities[i], source[i].Name, fmt.Sprintf("entities[%d]", i)
		e.Fields = slices.Clone(e.Fields)
		for j := range e.Fields {
			f, at := &e.Fields[j], fmt.Sprintf("%s.fields[%d]", path, j)
			if f.To != "" {
				f.To = r.entity(at+".to", f.To)
			}
			f.UniqueComposite = fields(at+".unique_composite", name, f.UniqueComposite)
			if f.NameFrom != "" {
				f.NameFrom = r.field(at+".name_from", name, f.NameFrom)
			}
		}
		e.GenerationFields = fields(path+".generation_fields", name, e.GenerationFields)
		if e.Observations != nil {
			observations := make(map[string][]string, len(e.Observations))
			for _, owner := range slices.Sorted(maps.Keys(e.Observations)) {
				observations[owner] = fields(path+".observations."+owner, name, e.Observations[owner])
			}
			e.Observations = observations
		}
		if e.CleanupTargets != nil {
			targets := make(map[string]string, len(e.CleanupTargets))
			for _, owner := range slices.Sorted(maps.Keys(e.CleanupTargets)) {
				targets[owner] = r.field(path+".cleanup_targets."+owner, name, e.CleanupTargets[owner])
			}
			e.CleanupTargets = targets
		}
		e.Relationships = slices.Clone(e.Relationships)
		for j := range e.Relationships {
			if s := &e.Relationships[j].SubjectField; *s != "" {
				*s = r.field(fmt.Sprintf("%s.relationships[%d].subject_field", path, j), name, *s)
			}
		}
		e.References = maps.Clone(e.References)
		for _, field := range slices.Sorted(maps.Keys(e.References)) {
			if reference := e.References[field]; reference.WithinField() != "" {
				reference.Within = r.field(path+".references."+field+".within", name, reference.Within)
				e.References[field] = reference
			}
		}
		e.References = byField(r, path+".references", name, e.References)
		if e.Tree != nil {
			tree := *e.Tree
			tree.Parent = r.field(path+".tree.parent", name, tree.Parent)
			if tree.CountBy != "" {
				tree.CountBy = r.field(path+".tree.count_by", name, tree.CountBy)
			}
			e.Tree = &tree
		}
		if e.Events != nil {
			events := *e.Events
			events.Fields = fields(path+".events.fields", name, events.Fields)
			events.PIIReasons = byField(r, path+".events.pii_reasons", name, events.PIIReasons)
			e.Events = &events
		}
	}

	sd.Collections = slices.Clone(sd.Collections)
	for i := range sd.Collections {
		c := &sd.Collections[i]
		path, entity := "collections."+c.Name, c.Entity
		c.Entity = r.entity(path+".entity", entity)
		if c.Entity != entity {
			c.EntityLabel = entity
		}
		c.Scope = byField(r, path+".scope", entity, c.Scope)
		for field, parent := range c.Scope {
			c.Scope[field] = r.entity(path+".scope", parent)
		}
		c.Implicit = byField(r, path+".implicit", entity, c.Implicit)
		c.UpsertKey = fields(path+".upsert_key", entity, c.UpsertKey)
		c.OldPatchable = slices.Clone(c.OldPatchable)
		for j := range c.OldPatchable {
			c.OldPatchable[j].Name = r.field(fmt.Sprintf("%s.old_patchable[%d].name", path, j), entity, c.OldPatchable[j].Name)
		}
		c.Patchable = fields(path+".patchable", entity, c.Patchable)
	}

	sd.Invariants = slices.Clone(sd.Invariants)
	for i := range sd.Invariants {
		v, path := &sd.Invariants[i], fmt.Sprintf("invariants[%d]", i)
		on, _, _ := strings.Cut(v.On, ".")
		v.On = dotted(path+".on", v.On)
		v.By = fields(path+".by", on, v.By)
		if v.Where != "" {
			// A term starts with its field; what comes after the operator is a value and no name.
			terms := strings.Split(v.Where, " and ")
			for j, term := range terms {
				if at := whereField.FindStringSubmatchIndex(term); at != nil {
					terms[j] = term[:at[2]] + r.field(path+".where", on, term[at[2]:at[3]]) + term[at[3]:]
				}
			}
			v.Where = strings.Join(terms, " and ")
		}
		if v.Range != "" {
			bounds := strings.Split(v.Range, ",")
			for j, bound := range bounds {
				if name := strings.TrimSpace(bound); name != "" {
					bounds[j] = strings.Replace(bound, name, r.field(path+".range", on, name), 1)
				}
			}
			v.Range = strings.Join(bounds, ",")
		}
		// The parent of a sum_limit is the reference field of the entity, or the entity it refers to in any case.
		if parent, limit, ok := strings.Cut(v.Parent, "."); ok {
			at := path + ".parent"
			if target, isField := to(on, parent); isField {
				v.Parent = r.field(at, on, parent) + "." + r.field(at, target, limit)
			} else {
				declared := r.folded(parent)
				limit = r.field(at, declared, limit)
				if next := r.entity(at, declared); next != declared {
					parent = next
				}
				v.Parent = parent + "." + limit
			}
		}
	}

	sd.Commands = slices.Clone(sd.Commands)
	for i := range sd.Commands {
		c, path := &sd.Commands[i], fmt.Sprintf("commands[%d]", i)
		c.Writes, c.Reads = entities(path+".writes", c.Writes), entities(path+".reads", c.Reads)
		c.Lists = lists(path, c.Lists)
		c.ResetsAttempts = each(path+".resets_attempts", c.ResetsAttempts, dotted)
	}
	sd.Queries = slices.Clone(sd.Queries)
	for i := range sd.Queries {
		sd.Queries[i].Reads = entities(fmt.Sprintf("queries[%d].reads", i), sd.Queries[i].Reads)
	}
	sd.Controllers = slices.Clone(sd.Controllers) // identify gives each its ID
	sd.Workers = slices.Clone(sd.Workers)
	for i := range sd.Workers {
		w, path := &sd.Workers[i], fmt.Sprintf("workers[%d]", i)
		w.Writes, w.Reads = entities(path+".writes", w.Writes), entities(path+".reads", w.Reads)
		w.Lists = lists(path, w.Lists)
	}
	sd.Observations = slices.Clone(sd.Observations)
	for i := range sd.Observations {
		o := &sd.Observations[i]
		o.EmittedBy = each(fmt.Sprintf("observations[%d].emitted_by", i), o.EmittedBy, r.action)
		o.Fields = slices.Clone(o.Fields)
		for j := range o.Fields {
			// The type Entity.field reads the field; enum(...), bool and measure(...) name none.
			if text := strings.TrimSpace(o.Fields[j].Type); entityField.MatchString(text) {
				o.Fields[j].Type = dotted(fmt.Sprintf("observations[%d].fields[%d].type", i, j), text)
			}
		}
	}
	return sd
}

var (
	whereField  = regexp.MustCompile(`^\s*([a-z][a-z0-9_]*)\s*(?:=|<>|!=)`)
	entityField = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*\.[a-z][a-z0-9_]*$`)
)

// each gives a copy of the list with each item rewritten at its path; nil and empty stay as they are.
func each(path string, in []string, rewrite func(path, text string) string) []string {
	out := slices.Clone(in)
	for i := range out {
		out[i] = rewrite(fmt.Sprintf("%s[%d]", path, i), out[i])
	}
	return out
}

// byField gives a copy of a map whose keys are fields of the entity, with each key rewritten.
func byField[T any](r references, path, entity string, in map[string]T) map[string]T {
	if in == nil {
		return nil
	}
	out := make(map[string]T, len(in))
	for _, name := range slices.Sorted(maps.Keys(in)) {
		out[r.field(path+"."+name, entity, name)] = in[name]
	}
	return out
}
