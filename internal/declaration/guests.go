package declaration

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	core "github.com/authzed/spicedb/pkg/proto/core/v1"

	"github.com/910-software-solutions/stego/internal/types"
)

// The guests of a tenant (ST-DECL-EN32): people outside a tenant who reach one row of it through a share. The checks hold
// a declaration with guests to two rules. Only a share, and the create of a row by the guest, put a guest in a relation
// (ST-DECL-INV133). And what a guest reaches is computed from the schema, and ends with the share (ST-DECL-INV134).

const (
	guestsPath = "tenancy.guests"
	// maxGuests and maxPeople bound the numbers of the guests.
	maxGuests = 10_000
	maxPeople = 100

	ruleGuests     = "guests"
	ruleGuestReach = "guest-reach"
)

func guestsFault(category, path, found, format string, args ...any) ValidationError {
	return ValidationError{Category: category, Rule: ruleGuests, Path: path, Found: found, Message: fmt.Sprintf(format, args...) + " (ST-DECL-INV133)"}
}

func sharePath(entity int, relation string) string {
	return fmt.Sprintf("entities[%d].shares.%s", entity, relation)
}

// declaredGuests gives the guests of a declaration that can have them, or nil.
func declaredGuests(service *types.ServiceDeclaration) *types.TenantGuests {
	if !statedPooled(service) || service.Tenancy.Provisioning == nil {
		return nil
	}
	return service.Tenancy.Guests
}

// share is one share relation of a declaration.
type share struct {
	index    int // of the entity
	entity   types.Entity
	relation string
	givenBy  string
}

func (s share) path() string { return sharePath(s.index, s.relation) }
func (s share) node() string { return s.entity.ResourceType + "#" + s.relation }

// declaredShares gives each share of the live entities, in a fixed order.
func declaredShares(service *types.ServiceDeclaration) []share {
	var shares []share
	for i, e := range service.Entities {
		for _, relation := range sortedKeys(e.Shares) {
			shares = append(shares, share{index: i, entity: e, relation: relation, givenBy: e.Shares[relation].GivenBy})
		}
	}
	return shares
}

// guestTypeFaults refuses the subject type guest for the members, and for a person whom a field names, in each service: the
// runtime takes that type for a guest alone, so it would refuse each such request (ST-SUP-RP06-LC07). A resource type of
// that name stays good in a service with no guests, because the ID of a row holds its tenant.
func guestTypeFaults(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	if subjectTypeOf(service) == types.GuestSubjectType {
		faults = append(faults, guestsFault("service", "authorization.subject_from_identity", types.GuestSubjectType, "the members are the subject type %s, which is the type of the guests; a guest would then hold each right that the person has as a member. Name another type, such as user", types.GuestSubjectType))
	}
	if declaredGuests(service) != nil || slices.ContainsFunc(service.Entities, func(e types.Entity) bool { return e.ResourceType == types.GuestSubjectType }) {
		return faults // The check with the schema refuses each relationship that names a guest.
	}
	for i, e := range service.Entities {
		for j, r := range e.Relationships {
			if r.SubjectType == types.GuestSubjectType {
				faults = append(faults, guestsFault("service", fmt.Sprintf("entities[%d].relationships[%d].subject_type", i, j), r.SubjectType, "the relationship %s of %s names the subject type %s, which the runtime keeps for a guest of another tenant and refuses here; give these people another type in the schema, such as visitor", r.Relation, e.Name, types.GuestSubjectType))
			}
		}
	}
	return faults
}

// validateGuests holds the guests and the shares to the parts of ST-DECL-INV133 that need no schema.
func validateGuests(service *types.ServiceDeclaration) []ValidationError {
	shares := declaredShares(service)
	var guests *types.TenantGuests
	if service.Tenancy != nil {
		guests = service.Tenancy.Guests
	}
	faults := guestTypeFaults(service)
	if guests == nil {
		if len(shares) == 0 {
			return faults
		}
		return append(faults, guestsFault("service", shares[0].path(), shares[0].relation, "the entity %s has shares, and the service declares no guests, so nobody could give one; add %s with the permission that lists the guests, such as {permission: see_guests}, or remove shares", shares[0].entity.Name, guestsPath))
	}
	fault := func(path, found, format string, args ...any) {
		faults = append(faults, guestsFault("service", path, found, format, args...))
	}
	if declaredGuests(service) == nil {
		fault(guestsPath, "", "the guests of a tenant need a pooled tenancy with its tenant provisioning, and this service has none; bind authorization and declare tenancy.kind: pooled, or remove %s", guestsPath)
		return faults
	}
	if len(shares) == 0 {
		fault(guestsPath, "", "the service declares guests, and no entity has shares, so nobody could become one; add shares to the entity whose rows people share, such as shares: {reader: {given_by: manage}}, or remove %s", guestsPath)
	}
	switch guests.Permission {
	case "":
		fault(guestsPath+".permission", "", "the guests name no permission; name the one that lists all guests of a tenant and may end each share, such as see_guests")
	case types.PermissionPublic:
		fault(guestsPath+".permission", guests.Permission, "the guests name the permission public, so each member could see all guests and end each share; name a permission of the schema, such as see_guests")
	}
	faults = append(faults, invitationFaults(guestsPath, guests.RecentSignIn, guests.InvitationLife, []invitationCount{{"open_invitations", guests.Open(), maxOpenInvitations}})...)
	for _, n := range []invitationCount{{"max_guests", guests.Guests(), maxGuests}, {"max_people", guests.People(), maxPeople}} {
		if n.n < 1 || n.n > n.high {
			fault(guestsPath+"."+n.key, strconv.Itoa(n.n), "%s is a whole number from 1 to %d", n.key, n.high)
		}
	}
	if start := guests.InNewTenants(); start != types.GuestsAllowed && start != types.GuestsNotAllowed {
		fault(guestsPath+".new_tenants", start, "new_tenants says whether a new tenant allows guests before its administrator chooses; write %s, or %s, or leave it out for %[1]s", types.GuestsAllowed, types.GuestsNotAllowed)
	}
	for i, e := range service.Entities {
		if e.ResourceType == types.GuestSubjectType {
			fault(fmt.Sprintf("entities[%d].resource_type", i), e.ResourceType, "the entity %s has the resource type %s, which is the type of the people who are guests in a service with guests; give the entity another resource type", e.Name, types.GuestSubjectType)
		}
	}
	for _, s := range shares {
		if s.entity.ResourceType == "" {
			fault(s.path(), s.relation, "the entity %s has shares and no resource type, so no relation of it exists; add resource_type, or share the row above it", s.entity.Name)
			continue
		}
		own := s.entity
		own.Shares = nil
		if why := RuntimeRelations(own)[s.relation]; why != "" {
			fault(s.path(), s.relation, "the share %s of %s is %s; a share is given and ended by an invitation only, so give it a relation of its own", s.relation, s.entity.Name, why)
		} else if s.relation == tenantRelationName || strings.HasPrefix(s.relation, WorkerRelationPrefix) {
			fault(s.path(), s.relation, "the share %s of %s is a relation that the runtime writes itself; name another relation", s.relation, s.entity.Name)
		}
		switch s.givenBy {
		case "":
			fault(s.path()+".given_by", "", "the share %s of %s names no permission in given_by; name the permission of the row that gives it, such as manage", s.relation, s.entity.Name)
		case types.PermissionPublic:
			fault(s.path()+".given_by", s.givenBy, "the share %s of %s is given by public, so each person who sees the row could share it; name a permission of %s, such as manage", s.relation, s.entity.Name, s.entity.ResourceType)
		}
	}
	for i, slot := range service.Slots {
		for j, written := range slot.RelationshipsWritten {
			for _, s := range shares {
				if written == s.node() {
					fault(fmt.Sprintf("slots[%d].relationships_written[%d]", i, j), written, "the binding of %s at %s writes %s, which is a share; a share is given and ended by an invitation only, so write another relation", slot.Collection, slot.Slot, written)
				}
			}
		}
	}
	return faults
}

// validateGuestsServed refuses guests in a service that has no part which admits one: the declaration would say that a
// person can share a row, and nobody could.
func validateGuestsServed(service *types.ServiceDeclaration, facts Facts) []ValidationError {
	if !facts.GuestsUnserved || service.Tenancy == nil || service.Tenancy.Guests == nil {
		return nil
	}
	return []ValidationError{{Category: "service", Rule: ruleGuests, Path: guestsPath,
		Message: "the archetype of this service has no part that serves guests, so nobody could share a row; choose one whose service runs on the command and the query components, such as rest-crud or rpc-service, or remove tenancy.guests and shares"}}
}

// admitsGuest tells whether the relation of the type admits a guest in any form.
func (s *AuthzSchema) admitsGuest(typeName, relation string) bool {
	return slices.ContainsFunc(s.definitions[typeName].subjects[relation], func(subject schemaSubject) bool {
		return subject.namespace == types.GuestSubjectType
	})
}

// AdmitsPlainGuest tells whether the relation of the type admits a guest, and only as itself. The runtime writes the
// relation of the caller for a guest who creates a row only when it does.
func (s *AuthzSchema) AdmitsPlainGuest(typeName, relation string) bool {
	return s.admitsGuest(typeName, relation) && s.plainGuest(typeName, relation)
}

// plainGuest tells whether the relation admits a guest only as itself: no wildcard, no caveat and no expiration.
func (s *AuthzSchema) plainGuest(typeName, relation string) bool {
	subjects, _ := s.RelationSubjects(typeName, relation)
	for _, subject := range subjects {
		if subject.Type == types.GuestSubjectType && !plainSubject(subject, types.GuestSubjectType) {
			return false
		}
	}
	return true
}

// checkGuestsSchema holds the guests to the schema: who can be put in a relation as a guest (ST-DECL-INV133), and, when
// that holds, what a guest reaches (ST-DECL-INV134).
func checkGuestsSchema(service *types.ServiceDeclaration, schema *AuthzSchema) []ValidationError {
	guests := declaredGuests(service)
	if guests == nil || len(validateGuests(service)) > 0 {
		return nil // validateGuests gives the faults that come first.
	}
	faults := checkGuestRelations(service, schema)
	faults = append(faults, checkGuestsPermission(service, schema, guests)...)
	if len(faults) > 0 {
		return faults
	}
	m := newGuestModel(service, schema)
	faults = append(faults, m.checkGivers()...)
	return append(faults, m.checkReach()...)
}

// checkGuestRelations holds the relations of the schema to ST-DECL-INV133: the type guest has nothing of its own, each
// share admits one person and one guest and nothing else, and each other relation that admits a guest is that of a
// declared relationship of the caller.
func checkGuestRelations(service *types.ServiceDeclaration, schema *AuthzSchema) []ValidationError {
	const schemaPath = "authorization.schema_path"
	person := subjectTypeOf(service)
	var faults []ValidationError
	fault := func(path, found, format string, args ...any) {
		faults = append(faults, guestsFault("authorization", path, found, format, args...))
	}
	guest, defined := schema.definitions[types.GuestSubjectType]
	if !defined {
		fault(schemaPath, types.GuestSubjectType, "the service declares guests, and the schema %s defines no type %s; add definition %s {}", schema.Path, types.GuestSubjectType, types.GuestSubjectType)
		return faults
	}
	if len(guest.relations)+len(guest.permissions) > 0 {
		fault(schemaPath, types.GuestSubjectType, "the type %s of the schema %s has relations or permissions; it is only the type of a person, so write definition %s {}", types.GuestSubjectType, schema.Path, types.GuestSubjectType)
	}
	shared, caller := map[string]bool{}, map[string]bool{}
	for _, s := range declaredShares(service) {
		shared[s.node()] = true
		definition, ok := schema.definitions[s.entity.ResourceType]
		if !ok {
			continue // validateSchemaNames refuses the resource type.
		}
		if !hasRelation(definition, s.relation) {
			fault(s.path(), s.relation, "the share %s is no relation of %s in the schema %s; add relation %s: %s | %s", s.relation, s.entity.ResourceType, schema.Path, s.relation, person, types.GuestSubjectType)
			faults[len(faults)-1].Allowed = sortedKeys(definition.relations)
			continue
		}
		subjects, _ := schema.RelationSubjects(s.entity.ResourceType, s.relation)
		if len(subjects) != 2 || !slices.ContainsFunc(subjects, func(subject SchemaSubject) bool { return plainSubject(subject, person) }) ||
			!slices.ContainsFunc(subjects, func(subject SchemaSubject) bool { return plainSubject(subject, types.GuestSubjectType) }) {
			fault(s.path(), s.node(), "the share %s of the schema %s does not admit exactly one %s and one %s, so it could hold somebody whom no invitation named; write relation %s: %s | %s", s.node(), schema.Path, person, types.GuestSubjectType, s.relation, person, types.GuestSubjectType)
		}
	}
	for i, e := range service.Entities {
		for j, r := range e.Relationships {
			if r.SubjectSource == types.SubjectSourceCaller && r.SubjectType == person {
				caller[e.ResourceType+"#"+r.Relation] = true
			}
			if r.SubjectType == types.GuestSubjectType {
				fault(fmt.Sprintf("entities[%d].relationships[%d].subject_type", i, j), r.SubjectType, "the relationship %s of %s names the subject type %s; the runtime takes the type %s for a guest who creates the row, and nothing else makes a person a guest, so write subject_type: %s", r.Relation, e.Name, types.GuestSubjectType, types.GuestSubjectType, person)
			}
		}
	}
	for _, typeName := range schema.typeNames() {
		definition := schema.definitions[typeName]
		for _, relation := range sortedKeys(definition.subjects) {
			node := typeName + "#" + relation
			for _, subject := range definition.subjects[relation] {
				if shared[subject.namespace+"#"+subject.relation] {
					fault(schemaPath, node, "the relation %s of the schema %s admits %s#%s, which is a share; whoever gets the share would get this too, and nothing proves that the giver has it. Admit a permission of %s in place of it", node, schema.Path, subject.namespace, subject.relation, subject.namespace)
				}
			}
			if shared[node] || !schema.admitsGuest(typeName, relation) {
				continue
			}
			switch {
			case typeName == service.Tenancy.Provisioning.ResourceType || typeName == TenantResourceType:
				fault(schemaPath, node, "the relation %s of the schema %s admits %s, so a guest could hold a right on the whole tenant; take %s out of it", node, schema.Path, types.GuestSubjectType, types.GuestSubjectType)
			case !caller[node]:
				fault(schemaPath, node, "the relation %s of the schema %s admits %s, and it is no share and no relationship of a caller, so nothing says who puts a guest there; take %s out of it, or declare it in shares of its entity", node, schema.Path, types.GuestSubjectType, types.GuestSubjectType)
			case !schema.plainGuest(typeName, relation):
				fault(schemaPath, node, "the relation %s of the schema %s admits %s as a wildcard, or with a caveat or an expiration; write it as %s alone", node, schema.Path, types.GuestSubjectType, types.GuestSubjectType)
			}
		}
		for _, permission := range sortedKeys(definition.permissions) {
			eachChild(definition.rewrites[permission], func(child *core.SetOperation_Child) {
				tupleset, computed, _, ok := arrowOf(child)
				if !ok {
					return
				}
				for _, subject := range definition.subjects[tupleset] {
					if shared[subject.namespace+"#"+computed] {
						fault(schemaPath, typeName+"#"+permission, "the permission %s of %s takes %s->%s, and %s#%s is a share; whoever gets the share would get this too, and nothing proves that the giver has it. Take a permission of %s in place of it", permission, typeName, tupleset, computed, subject.namespace, computed, subject.namespace)
						return
					}
				}
			})
		}
	}
	return faults
}

// checkGuestsPermission holds the permission of the guests to the resource type of the provisioning (ST-DECL-INV133).
func checkGuestsPermission(service *types.ServiceDeclaration, schema *AuthzSchema, guests *types.TenantGuests) []ValidationError {
	provisioning := service.Tenancy.Provisioning
	definition, defined := schema.definitions[provisioning.ResourceType]
	if !defined {
		return nil // checkProvisioningSchema refuses the type.
	}
	path, permission := guestsPath+".permission", guests.Permission
	of := map[string]string{provisioning.Provision: "provisions a tenant", provisioning.Retire: "retires a tenant", listTenantsPermission: "lists the tenants of the service"}
	if self := provisioning.SelfService; self != nil {
		of[self.Permission] = "opens a tenant"
	}
	switch {
	case !definition.permissions[permission]:
		fault := guestsFault("authorization", path, permission, "the guests name the permission %q, which the resource type %s of the schema %s lacks; add it, such as permission %s = %s", permission, provisioning.ResourceType, schema.Path, permission, provisioning.Admin)
		fault.Allowed = sortedKeys(definition.permissions)
		return []ValidationError{fault}
	case of[permission] != "":
		return []ValidationError{guestsFault("authorization", path, permission, "the guests name the permission %s, which %s and is of the whole service; name one of a tenant, such as see_guests", permission, of[permission])}
	case schema.reachesWildcard(provisioning.ResourceType, permission):
		return []ValidationError{guestsFault("authorization", path, permission, "the guests name the permission %s, which reaches a wildcard subject of the schema %s, so each member could see all guests and end each share", permission, schema.Path)}
	}
	return nil
}

// guestModel is a declaration with guests and its schema, with what a guest reaches.
type guestModel struct {
	service *types.ServiceDeclaration
	schema  *AuthzSchema
	shares  []share
	// reach holds each relation and permission that a guest with every share can hold, and alone those that a guest holds
	// through the rows that they created, with no share left.
	reach, alone map[string]bool
}

func newGuestModel(service *types.ServiceDeclaration, schema *AuthzSchema) *guestModel {
	m := &guestModel{service: service, schema: schema, shares: declaredShares(service)}
	var nodes []string
	for _, s := range m.shares {
		nodes = append(nodes, s.node())
	}
	var created []string
	m.reach, created = m.reachOf(nodes)
	m.alone = schema.guestReach(created)
	return m
}

// guestReach computes each relation and permission of the schema, as type#name, that a guest can hold who is in the given
// relations of some rows. An arrow leads from each row to each row, because the runtime relates the rows. It runs on the
// AND/OR graph of wildcardReach, so an intersection needs each of its parts, an exclusion its base, and the work grows
// with the size of the schema.
func (s *AuthzSchema) guestReach(in []string) map[string]bool {
	g := &reachGraph{guests: true, named: map[string]int{}, arrows: map[string]int{}, edges: map[[2]int]bool{}}
	for _, node := range in {
		g.start(g.name(node))
	}
	for typeName, definition := range s.definitions {
		for name, subjects := range definition.subjects {
			for _, subject := range subjects {
				if subject.relation != "" && subject.relation != "..." {
					g.input(g.name(typeName+"#"+name), g.name(subject.namespace+"#"+subject.relation))
				}
			}
		}
		for name, rewrite := range definition.rewrites {
			g.input(g.name(typeName+"#"+name), s.rewriteGate(g, typeName, rewrite))
		}
	}
	return g.run()
}

// reachOf gives what a guest reaches who holds the given shares, with the rows that they can then create, and the
// relations of the caller of these rows.
func (m *guestModel) reachOf(shares []string) (reach map[string]bool, created []string) {
	in := slices.Clone(shares)
	for {
		reach = m.schema.guestReach(in)
		created = created[:0]
		for _, e := range m.service.Entities {
			if !m.creates(e, reach) {
				continue
			}
			for _, r := range e.Relationships {
				if r.SubjectSource == types.SubjectSourceCaller && m.schema.admitsGuest(e.ResourceType, r.Relation) {
					created = append(created, e.ResourceType+"#"+r.Relation)
				}
			}
		}
		if len(shares)+len(created) == len(in) {
			return reach, created
		}
		in = append(slices.Clone(shares), created...)
	}
}

// guestOperation is one operation of the service that a guest reaches.
type guestOperation struct {
	path string // of the permission that it decides
	text string
	// entity is the index of its entity and operation its name, for an operation of a collection; command and query are the
	// index of the command or the query, or -1.
	entity         int
	operation      types.Operation
	command, query int
}

// operations gives each operation that the reach opens, in the order of the declaration.
func (m *guestModel) operations(reach map[string]bool) []guestOperation {
	var out []guestOperation
	for i, e := range m.service.Entities {
		for _, op := range sortedOperations(e.Permissions) {
			if m.opens(e, op, reach) {
				out = append(out, guestOperation{path: fmt.Sprintf("entities[%d].permissions.%s", i, op), text: string(op) + " of " + e.WrittenName(), entity: i, operation: op, command: -1, query: -1})
			}
		}
	}
	for i, c := range m.service.Commands {
		if reach[c.ResourceType+"#"+c.Permission] {
			out = append(out, guestOperation{path: commandPath(i) + ".permission", text: "the command " + c.Name, entity: -1, command: i, query: -1})
		}
	}
	for i, q := range m.service.Queries {
		if reach[q.ResourceType+"#"+q.Permission] {
			out = append(out, guestOperation{path: queryPath(i) + ".permission", text: "the query " + q.Name, entity: -1, command: -1, query: i})
		}
	}
	return out
}

// opens tells whether the reach opens the operation of a collection over the entity. An operation that decides nothing is
// never open to a guest, but for a create that decides a reference.
func (m *guestModel) opens(e types.Entity, op types.Operation, reach map[string]bool) bool {
	if e.ResourceType == "" || !m.served(e, op) {
		return false
	}
	permission := e.Permissions[op]
	decided := permission != "" && permission != types.PermissionPublic
	if op != types.OpCreate && op != types.OpUpsert {
		return decided && reach[e.ResourceType+"#"+permission]
	}
	if op == types.OpCreate && decided && types.CreatesTopLevel(m.service.Collections, e.Name) {
		return false // It is decided on the service-level resource, where no guest is.
	}
	return decided && reach[e.ResourceType+"#"+permission] || len(m.referencesOf(e, reach)) > 0
}

// served tells whether a collection serves the operation. The upload of a file goes with each collection.
func (m *guestModel) served(e types.Entity, op types.Operation) bool {
	return slices.ContainsFunc(m.service.Collections, func(c types.Collection) bool {
		return c.Entity == e.Name && (op == types.OpUpload || slices.Contains(c.Operations, op))
	})
}

// referencesOf gives the fields of the entity whose reference a guest with the reach may set: the permission of the
// reference is open on the row above.
func (m *guestModel) referencesOf(e types.Entity, reach map[string]bool) []string {
	var fields []string
	for _, f := range e.Fields {
		reference, ok := e.References[f.Name]
		if _, to := entityIndex(m.service.Entities, f.To); ok && to != nil && to.ResourceType != "" && reach[to.ResourceType+"#"+reference.Permission] {
			fields = append(fields, f.Name)
		}
	}
	return fields
}

// creates tells whether a guest with the reach can create a row of the entity.
func (m *guestModel) creates(e types.Entity, reach map[string]bool) bool {
	if m.opens(e, types.OpCreate, reach) || m.opens(e, types.OpUpsert, reach) {
		return true
	}
	return slices.ContainsFunc(m.service.Commands, func(c types.Command) bool {
		return slices.Contains(c.Writes, e.Name) && reach[c.ResourceType+"#"+c.Permission]
	})
}

// checkGivers holds each share to its giver (ST-DECL-INV133): the permission that gives it is one of the resource type
// that no guest and no wildcard reaches, and each way to hold it is a way to hold each permission of the row that the
// share opens, so nobody gives more than they have. An arrow and a subject set take permissions only (checkGuestRelations),
// so what the share opens on another row opens to the giver too.
func (m *guestModel) checkGivers() []ValidationError {
	var faults []ValidationError
	for _, s := range m.shares {
		typeName, path := s.entity.ResourceType, s.path()+".given_by"
		definition := m.schema.definitions[typeName]
		fault := func(format string, args ...any) {
			faults = append(faults, guestsFault("authorization", path, s.givenBy, format, args...))
		}
		if s.givenBy == types.ShareGivenByNobody {
			continue
		}
		if !definition.permissions[s.givenBy] {
			fault("the share %s of %s is given by %q, which is no permission of %s in the schema %s; name one, or %s when nobody gives the share any more", s.relation, s.entity.Name, s.givenBy, typeName, m.schema.Path, types.ShareGivenByNobody)
			faults[len(faults)-1].Allowed = sortedKeys(definition.permissions)
			continue
		}
		if m.schema.reachesWildcard(typeName, s.givenBy) {
			fault("the permission %s gives the share %s of %s, and it reaches a wildcard subject of the schema %s, so everyone could share each row", s.givenBy, s.relation, s.entity.Name, m.schema.Path)
			continue
		}
		if m.reach[typeName+"#"+s.givenBy] {
			fault("the permission %s gives the share %s of %s, and a guest reaches it in the schema %s, so a guest could share the row with others; give the share by a permission that only members reach", s.givenBy, s.relation, s.entity.Name, m.schema.Path)
			continue
		}
		givers, ok := m.schema.giversOf(typeName, s.givenBy)
		if !ok {
			fault("the permission %s gives the share %s of %s, and STEGO cannot read who holds it in the schema %s; write it as a union of relations and arrows", s.givenBy, s.relation, s.entity.Name, m.schema.Path)
			continue
		}
		if g, bad := m.conditional(typeName, givers); bad {
			fault("%s holds the permission %s of %s, and the schema %s gives it with a caveat or an expiration; a share has no such condition, so its giver could give more than they have. Give the share by a permission with no condition", g, s.givenBy, typeName, m.schema.Path)
			continue
		}
		opened := m.schema.onRow(typeName, s.relation)
		for _, g := range givers {
			if lacks := slices.DeleteFunc(slices.Clone(opened), func(name string) bool { return m.schema.covers(typeName, g, name) }); len(lacks) > 0 {
				fault("%s holds the permission %s of %s, which gives the share %s, and STEGO cannot prove that it holds %s too, which the share opens; a person could then give more than they have. Write %s as a union that takes %s", g, s.givenBy, typeName, s.relation, strings.Join(lacks, " and "), strings.Join(lacks, " and "), g)
				break
			}
		}
	}
	return faults
}

// conditional gives the first giver that the schema gives with a caveat or an expiration.
func (m *guestModel) conditional(typeName string, givers []giver) (giver, bool) {
	definition := m.schema.definitions[typeName]
	for _, g := range givers {
		relation := g.relation
		if relation == "" {
			relation = g.tupleset
		}
		if slices.ContainsFunc(definition.subjects[relation], func(s schemaSubject) bool { return s.caveat != "" || s.expiration }) {
			return g, true
		}
	}
	return giver{}, false
}

// onRow gives each permission of the type that takes the relation of the same row, directly or through other permissions
// of the type, sorted.
func (s *AuthzSchema) onRow(typeName, relation string) []string {
	definition := s.definitions[typeName]
	takes := map[string]bool{relation: true}
	for grown := true; grown; {
		grown = false
		for _, permission := range sortedKeys(definition.permissions) {
			eachChild(definition.rewrites[permission], func(child *core.SetOperation_Child) {
				if c := child.GetComputedUserset(); c != nil && takes[c.GetRelation()] && !takes[permission] {
					takes[permission], grown = true, true
				}
			})
		}
	}
	delete(takes, relation)
	return sortedKeys(takes)
}
