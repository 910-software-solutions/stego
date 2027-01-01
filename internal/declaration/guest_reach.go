package declaration

import (
	"fmt"
	"slices"
	"strings"

	core "github.com/authzed/spicedb/pkg/proto/core/v1"

	"github.com/910-software-solutions/stego/internal/types"
)

// What a guest reaches (ST-DECL-INV134). Each check takes the operations that the schema opens to a guest and refuses
// what would show or give the guest more than the shared row and the rows below it, or would stay after the share ended.

// checkReach gives the faults of ST-DECL-INV134.
func (m *guestModel) checkReach() []ValidationError {
	operations := m.operations(m.reach)
	faults := m.checkWholeTenant()
	faults = append(faults, m.checkConditions()...)
	faults = append(faults, m.checkStays(operations)...)
	faults = append(faults, m.checkUndecidedReads(operations)...)
	faults = append(faults, m.checkGivenRelations(operations)...)
	faults = append(faults, m.checkUniqueKeys(operations)...)
	return append(faults, m.checkCallerNames(operations)...)
}

func (m *guestModel) fault(path, found, format string, args ...any) ValidationError {
	return ValidationError{Category: "authorization", Rule: ruleGuestReach, Path: path, Found: found, Message: fmt.Sprintf(format, args...) + " (ST-DECL-INV134)"}
}

// checkWholeTenant refuses a schema in which a guest reaches a permission of the whole tenant.
func (m *guestModel) checkWholeTenant() []ValidationError {
	var faults []ValidationError
	for _, typeName := range []string{m.service.Tenancy.Provisioning.ResourceType, TenantResourceType} {
		for _, permission := range sortedKeys(m.schema.definitions[typeName].permissions) {
			if node := typeName + "#" + permission; m.reach[node] {
				faults = append(faults, m.fault("authorization.schema_path", node, "a guest reaches the permission %s of %s in the schema %s, which is a right on the whole tenant; take the way there out of it", permission, typeName, m.schema.Path))
			}
		}
	}
	return faults
}

// checkConditions refuses what the computation cannot follow, or what holds a person back as a member and not as a guest,
// in a permission or a relation that a guest reaches: an exclusion, an arrow .all(), a caveat and an expiration.
func (m *guestModel) checkConditions() []ValidationError {
	var faults []ValidationError
	for _, typeName := range m.schema.typeNames() {
		definition := m.schema.definitions[typeName]
		for _, relation := range sortedKeys(definition.subjects) {
			for _, subject := range definition.subjects[relation] {
				if (subject.caveat != "" || subject.expiration) && m.reach[subject.namespace+"#"+subject.relation] {
					faults = append(faults, m.fault("authorization.schema_path", typeName+"#"+relation, "a guest reaches the relation %s of %s in the schema %s through %s#%s with a caveat or an expiration, which STEGO cannot follow; take the condition away, or the way of the guest", relation, typeName, m.schema.Path, subject.namespace, subject.relation))
				}
			}
		}
		for _, permission := range sortedKeys(definition.permissions) {
			if !m.reach[typeName+"#"+permission] {
				continue
			}
			switch m.condition(typeName, definition.rewrites[permission]) {
			case "exclusion":
				faults = append(faults, m.fault("authorization.schema_path", typeName+"#"+permission, "a guest reaches the permission %s of %s in the schema %s through an exclusion: permission %s = %s. A person who is held back there as a member would not be held back as a guest; write it with no exclusion on the way of the guest", permission, typeName, m.schema.Path, permission, rewriteText(definition.rewrites[permission])))
			case "all":
				faults = append(faults, m.fault("authorization.schema_path", typeName+"#"+permission, "a guest reaches the permission %s of %s in the schema %s through an arrow .all(), which STEGO cannot follow: permission %s = %s. Write the arrow with ->", permission, typeName, m.schema.Path, permission, rewriteText(definition.rewrites[permission])))
			}
		}
	}
	return faults
}

// condition gives exclusion or all when a guest holds a part of the expression through one, else "".
func (m *guestModel) condition(typeName string, rewrite *core.UsersetRewrite) string {
	found := ""
	note := func(kind string) {
		if found == "" {
			found = kind
		}
	}
	if children := rewrite.GetExclusion().GetChild(); len(children) > 0 && m.holdsPart(typeName, children[0]) {
		note("exclusion")
	}
	children := append(append(slices.Clone(rewrite.GetUnion().GetChild()), rewrite.GetIntersection().GetChild()...), rewrite.GetExclusion().GetChild()...)
	for _, child := range children {
		if _, _, plain, arrow := arrowOf(child); arrow && !plain && m.holdsPart(typeName, child) {
			note("all")
		}
		if nested := child.GetUsersetRewrite(); nested != nil {
			note(m.condition(typeName, nested))
		}
	}
	return found
}

// holdsPart tells whether a guest holds one part of an expression of the type.
func (m *guestModel) holdsPart(typeName string, child *core.SetOperation_Child) bool {
	if c := child.GetComputedUserset(); c != nil {
		return m.reach[typeName+"#"+c.GetRelation()]
	}
	if tupleset, computed, _, ok := arrowOf(child); ok {
		return slices.ContainsFunc(m.schema.definitions[typeName].subjects[tupleset], func(subject schemaSubject) bool {
			return m.reach[subject.namespace+"#"+computed]
		})
	}
	nested := child.GetUsersetRewrite()
	switch {
	case nested == nil:
		return child.GetXNil() == nil // The compiler makes no other part today, and an unknown one counts as held.
	case nested.GetUnion() != nil:
		return slices.ContainsFunc(nested.GetUnion().GetChild(), func(c *core.SetOperation_Child) bool { return m.holdsPart(typeName, c) })
	case nested.GetIntersection() != nil:
		return !slices.ContainsFunc(nested.GetIntersection().GetChild(), func(c *core.SetOperation_Child) bool { return !m.holdsPart(typeName, c) })
	}
	base := nested.GetExclusion().GetChild()
	return len(base) > 0 && m.holdsPart(typeName, base[0])
}

// checkStays refuses a permission that a guest holds on a row that they created with no share left: the share ends, and
// the row stays open. Each way to hold it must go through a permission of a row above, which ends with the share.
func (m *guestModel) checkStays(operations []guestOperation) []ValidationError {
	var faults []ValidationError
	seen := map[string]bool{}
	check := func(path, typeName, permission string) {
		node := typeName + "#" + permission
		if permission == "" || permission == types.PermissionPublic || !m.alone[node] || seen[node] {
			return
		}
		seen[node] = true
		rewrite, _ := m.schema.PermissionRewrite(typeName, permission)
		faults = append(faults, m.fault(path, node, "a guest who creates a row of %s keeps the permission %s of it after the share ended, in the schema %s; each way to hold it must need a permission of the row above: permission %s = (%s) & %s", typeName, permission, m.schema.Path, permission, rewriteText(rewrite), m.above(typeName)))
	}
	for _, o := range operations {
		switch {
		case o.command >= 0:
			c := m.service.Commands[o.command]
			check(o.path, c.ResourceType, c.Permission)
			for i, name := range append(slices.Clone(c.Writes), c.Reads...) {
				_, e := entityIndex(m.service.Entities, name)
				if e == nil || e.ResourceType == "" {
					continue
				}
				check(o.path, e.ResourceType, e.Permissions[types.OpRead])
				if i < len(c.Writes) {
					check(o.path, e.ResourceType, c.Permission)
					for _, field := range m.referencesOf(*e, m.reach) {
						_, to := entityIndex(m.service.Entities, refersTo(*e, field))
						check(o.path, to.ResourceType, e.References[field].Permission)
					}
				}
			}
		case o.query >= 0:
			q := m.service.Queries[o.query]
			check(o.path, q.ResourceType, q.Permission)
			for _, name := range q.Reads {
				if _, e := entityIndex(m.service.Entities, name); e != nil && e.ResourceType != "" {
					check(o.path, e.ResourceType, e.Permissions[types.OpRead])
				}
			}
		default:
			e := m.service.Entities[o.entity]
			check(o.path, e.ResourceType, e.Permissions[o.operation])
			for _, field := range m.referencesOf(e, m.reach) {
				if o.operation != types.OpCreate && o.operation != types.OpUpsert {
					continue
				}
				_, to := entityIndex(m.service.Entities, refersTo(e, field))
				check(fmt.Sprintf("entities[%d].references.%s.permission", o.entity, field), to.ResourceType, e.References[field].Permission)
			}
		}
	}
	return faults
}

// refersTo gives the entity that a reference field names.
func refersTo(e types.Entity, field string) string {
	f, _ := findField(e, field)
	return f.To
}

// above gives the arrow to the read of a row above that a share opens, as the remedy names it.
func (m *guestModel) above(typeName string) string {
	for _, e := range m.service.Entities {
		if e.ResourceType != typeName {
			continue
		}
		for _, field := range sortedKeys(e.References) {
			if _, to := entityIndex(m.service.Entities, refersTo(e, field)); to != nil && m.reach[to.ResourceType+"#"+to.Permissions[types.OpRead]] {
				return e.References[field].Relation + "->" + to.Permissions[types.OpRead]
			}
		}
	}
	return "<the relation of the row above>-><its read permission>"
}

// checkUndecidedReads refuses a command and a query that a guest reaches and that reads an entity whose read decides
// nothing: its fill could give the guest any row of the tenant. A query decides only the read of the entity itself, and a
// command also that of the row above it (ST-SUP-RP10-LC13).
func (m *guestModel) checkUndecidedReads(operations []guestOperation) []ValidationError {
	var faults []ValidationError
	check := func(text, path, key string, names []string, decides func(types.Entity) bool) {
		for i, name := range names {
			if _, e := entityIndex(m.service.Entities, name); e != nil && !decides(*e) {
				faults = append(faults, m.fault(fmt.Sprintf("%s.%s[%d]", path, key, i), name, "%s is open to a guest and reads %s, whose read decides no permission, so its fill could show the guest each row of the tenant; give %s a read permission of the schema, or decide the operation on a permission that no share opens", text, e.WrittenName(), e.WrittenName()))
			}
		}
	}
	for _, o := range operations {
		if o.command >= 0 {
			check(o.text, commandPath(o.command), "writes", m.service.Commands[o.command].Writes, m.decidesRead)
			check(o.text, commandPath(o.command), "reads", m.service.Commands[o.command].Reads, m.decidesRead)
		} else if o.query >= 0 {
			check(o.text, queryPath(o.query), "reads", m.service.Queries[o.query].Reads, decidesOwnRead)
		}
	}
	return faults
}

// decidesRead tells whether the read of a row of the entity decides a permission: its own, or that of a row that it
// always refers to.
func (m *guestModel) decidesRead(e types.Entity) bool {
	if e.ResourceType != "" {
		return decidesOwnRead(e)
	}
	return slices.ContainsFunc(e.Fields, func(f types.Field) bool {
		_, to := entityIndex(m.service.Entities, f.To)
		return f.Type == types.FieldTypeRef && !f.Optional && to != nil && decidesOwnRead(*to)
	})
}

// decidesOwnRead tells whether the read of a row of the entity decides a permission of that row.
func decidesOwnRead(e types.Entity) bool {
	return e.ResourceType != "" && e.Permissions[types.OpRead] != "" && e.Permissions[types.OpRead] != types.PermissionPublic
}

// givesRights tells whether a permission of the type has an arrow through the relation, which written names as
// type#relation: a row in the relation then gives its own people rights on the row.
func (m *guestModel) givesRights(written string) bool {
	typeName, relation, _ := strings.Cut(written, "#")
	found := false
	for _, rewrite := range m.schema.definitions[typeName].rewrites {
		eachChild(rewrite, func(child *core.SetOperation_Child) {
			tupleset, _, _, arrow := arrowOf(child)
			found = found || arrow && tupleset == relation
		})
	}
	return found
}

// checkGivenRelations refuses an operation that a guest reaches and that puts a person of the guest's choice in a
// relation: the guest could let a friend in, or hold the relation after the share. It refuses a command and a slot too
// that puts a row in a relation through which rights come: the runtime decides the row that gets the relation, and not the
// one in it, so the guest could open the row to the people of a row that is not shared with them.
func (m *guestModel) checkGivenRelations(operations []guestOperation) []ValidationError {
	person := subjectTypeOf(m.service)
	namesPerson := func(written string) bool {
		typeName, relation, _ := strings.Cut(written, "#")
		return slices.ContainsFunc(m.schema.definitions[typeName].subjects[relation], func(s schemaSubject) bool {
			return s.namespace == person || s.namespace == types.GuestSubjectType || s.relation != "" && s.relation != "..."
		})
	}
	var faults []ValidationError
	seen := map[string]bool{}
	for _, o := range operations {
		if o.command >= 0 {
			for i, written := range m.service.Commands[o.command].RelationshipsWritten {
				if namesPerson(written) {
					faults = append(faults, m.fault(fmt.Sprintf("%s.relationships_written[%d]", commandPath(o.command), i), written, "%s is open to a guest and writes %s, which holds people, so a guest could give a person a right on the row; decide the command on a permission that no share opens, or take the relation out of it", o.text, written))
				} else if m.givesRights(written) {
					faults = append(faults, m.fault(fmt.Sprintf("%s.relationships_written[%d]", commandPath(o.command), i), written, "%s is open to a guest and writes %s, through which rights come to the row, so a guest could open the row to the people of another row; decide the command on a permission that no share opens, or take the relation out of it", o.text, written))
				}
			}
			continue
		}
		if o.entity < 0 {
			continue
		}
		for i, slot := range m.service.Slots {
			if !slices.ContainsFunc(m.service.Collections, func(c types.Collection) bool {
				return c.Name == slot.Collection && c.Entity == m.service.Entities[o.entity].Name
			}) {
				continue
			}
			for j, written := range slot.RelationshipsWritten {
				if path := fmt.Sprintf("slots[%d].relationships_written[%d]", i, j); namesPerson(written) && !seen[path] {
					seen[path] = true
					faults = append(faults, m.fault(path, written, "the binding of %s at %s writes %s, which holds people, and the %s is open to a guest, so a guest could give a person a right on the row; write the relation in a command that no share opens", slot.Collection, slot.Slot, written, o.text))
				} else if m.givesRights(written) && !seen[path] {
					seen[path] = true
					faults = append(faults, m.fault(path, written, "the binding of %s at %s writes %s, through which rights come to the row, and the %s is open to a guest, so a guest could open the row to the people of another row; write the relation in a command that no share opens", slot.Collection, slot.Slot, written, o.text))
				}
			}
		}
	}
	for i, e := range m.service.Entities {
		for j, r := range e.Relationships {
			if r.SubjectSource != types.SubjectSourceField {
				continue
			}
			if by := m.sets(i, r.SubjectField, operations); by != "" {
				faults = append(faults, m.fault(fmt.Sprintf("entities[%d].relationships[%d]", i, j), r.Relation, "a guest can set the field %s of %s with %s, and it puts a person in the relation %s, so a guest could give a person a right on the row; take that operation from the guest, or write the relation in a command that no share opens", r.SubjectField, e.WrittenName(), by, r.Relation))
			}
		}
	}
	return faults
}

// sets gives the first operation by which a guest sets the field of the entity, or "".
func (m *guestModel) sets(entity int, field string, operations []guestOperation) string {
	e := m.service.Entities[entity]
	f, _ := findField(e, field)
	for _, o := range operations {
		if o.command >= 0 && slices.Contains(m.service.Commands[o.command].Writes, e.Name) {
			return o.text
		}
		if o.entity != entity {
			continue
		}
		switch o.operation {
		case types.OpCreate, types.OpUpsert:
			if f.Writable != "never" {
				return "the " + o.text
			}
		case types.OpUpdate, types.OpPatch:
			if f.Writable == "" || f.Writable == "always" {
				return "the " + o.text
			}
		}
	}
	return ""
}

// checkUniqueKeys refuses a key that is unique over the tenant on an entity whose rows a guest writes: the conflict tells
// the guest that a row exists which they may not see. A key that holds a reference to a row that the share opens is unique
// below that row only.
func (m *guestModel) checkUniqueKeys(operations []guestOperation) []ValidationError {
	var faults []ValidationError
	for i, e := range m.service.Entities {
		check := func(path, what string, fields []string) {
			by := ""
			for _, name := range fields {
				f, ok := findField(e, name)
				if _, to := entityIndex(m.service.Entities, f.To); ok && f.Type == types.FieldTypeRef && to != nil && m.reachesRow(*to) {
					return
				}
				if by == "" {
					by = m.sets(i, name, operations)
				}
			}
			if by == "" {
				return
			}
			faults = append(faults, m.fault(path, strings.Join(fields, ", "), "a guest can write %s of %s with %s, and %s is unique over the whole tenant, so a conflict tells the guest that another row has the value; add the reference to the shared row to the key, or take that operation from the guest", strings.Join(fields, " and "), e.WrittenName(), by, what))
		}
		for j, f := range e.Fields {
			path := fmt.Sprintf("entities[%d].fields[%d]", i, j)
			if f.Unique {
				check(path+".unique", "it", []string{f.Name})
			}
			if len(f.UniqueComposite) > 0 {
				check(path+".unique_composite", "the key", f.UniqueComposite)
			}
		}
		for _, c := range m.service.Collections {
			if c.Entity == e.Name && len(c.UpsertKey) > 0 {
				check("collections."+c.Name+".upsert_key", "the key", c.UpsertLookup())
			}
		}
		for j, v := range m.service.Invariants {
			if v.On == e.Name && (v.Kind == "unique" || v.Kind == "no_overlap") {
				fields := slices.Clone(v.By)
				for _, bound := range strings.FieldsFunc(v.Range, func(r rune) bool { return r == ',' || r == ' ' }) {
					fields = append(fields, bound)
				}
				check(fmt.Sprintf("invariants[%d].by", j), "the key of the invariant "+v.Name, fields)
			}
		}
	}
	return faults
}

// reachesRow tells whether a guest holds a permission on rows of the entity.
func (m *guestModel) reachesRow(e types.Entity) bool {
	return e.ResourceType != "" && slices.ContainsFunc(sortedKeys(m.schema.definitions[e.ResourceType].permissions), func(permission string) bool {
		return m.reach[e.ResourceType+"#"+permission]
	})
}

// checkCallerNames refuses a field created_by or updated_by with no value_from on an entity whose rows a guest sees: it
// holds the text that an earlier version of STEGO wrote, which can be the e-mail address of a member.
func (m *guestModel) checkCallerNames(operations []guestOperation) []ValidationError {
	var faults []ValidationError
	seen := map[int]bool{}
	for _, o := range operations {
		// A create gives such a field no address, and a delete and an upload answer no row.
		if o.entity < 0 || seen[o.entity] || o.operation == types.OpCreate || o.operation == types.OpDelete || o.operation == types.OpUpload {
			continue
		}
		seen[o.entity] = true
		for j, f := range m.service.Entities[o.entity].Fields {
			if namesCaller(f) && !f.FromCaller() {
				faults = append(faults, m.fault(fmt.Sprintf("entities[%d].fields[%d]", o.entity, j), f.Name, "the %s is open to a guest, and the old values of the field %s can be the e-mail addresses of members. Hide it in this release: declare a drop of the field with its expand step, which keeps the values in the database, and name the field in api_breaks. A field with value_from holds the ID of an account, and a guest may read it", o.text, f.WrittenName()))
			}
		}
	}
	return faults
}

// ShareReach is what one share opens to the person who gets it: each operation, by a text that never changes with a name
// and by the text for people.
type ShareReach struct {
	Path             string
	Entity, Relation string
	Opens            []OpenedOperation
}

// OpenedOperation is one operation that a share opens.
type OpenedOperation struct{ ID, Text string }

// String gives the operations in one line.
func (r ShareReach) String() string {
	if len(r.Opens) == 0 {
		return "nothing"
	}
	texts := make([]string, len(r.Opens))
	for i, o := range r.Opens {
		texts[i] = o.Text
	}
	return strings.Join(texts, ", ")
}

// GuestReach gives, for each share of the declaration, the operations that it opens to a guest, with those on the rows
// that the guest then creates (ST-DECL-INV134). A declaration with no guests, or a nil schema, gives none.
func GuestReach(service *types.ServiceDeclaration, schema *AuthzSchema) []ShareReach {
	if service == nil || schema == nil || declaredGuests(service) == nil {
		return nil
	}
	m := &guestModel{service: service, schema: schema, shares: declaredShares(service)}
	var out []ShareReach
	for _, s := range m.shares {
		reach, _ := m.reachOf([]string{s.node()})
		r := ShareReach{Path: s.path(), Entity: s.entity.Name, Relation: s.relation}
		for _, o := range m.operations(reach) {
			id := o.text
			if o.entity >= 0 {
				id = string(o.operation) + " of " + service.Entities[o.entity].Name
			}
			r.Opens = append(r.Opens, OpenedOperation{ID: id, Text: o.text})
		}
		out = append(out, r)
	}
	return out
}

// GuestReachChanges gives a sentence for each share of the base that opens more in the head: the guests who hold it today
// get the operation with the release, and nobody shared that with them (ST-DECL-INV134).
func GuestReachChanges(base, head []ShareReach) []string {
	var changes []string
	for _, now := range head {
		at := slices.IndexFunc(base, func(b ShareReach) bool { return b.Entity == now.Entity && b.Relation == now.Relation })
		if at < 0 {
			continue
		}
		var added []string
		for _, o := range now.Opens {
			if !slices.ContainsFunc(base[at].Opens, func(b OpenedOperation) bool { return b.ID == o.ID }) {
				added = append(added, o.Text)
			}
		}
		if len(added) > 0 {
			changes = append(changes, fmt.Sprintf("the share %s of %s now opens %s too, also to each guest who has it already", now.Relation, now.Entity, strings.Join(added, ", ")))
		}
	}
	return changes
}

// GuestReachSettings gives what each share opens as settings, so that stego validate shows it beside the declaration.
func GuestReachSettings(service *types.ServiceDeclaration, schema *AuthzSchema) []Setting {
	var settings []Setting
	for _, r := range GuestReach(service, schema) {
		settings = append(settings, Setting{Path: r.Path + ".opens", Value: r.String(), Default: true})
	}
	return settings
}
