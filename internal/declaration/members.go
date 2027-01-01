package declaration

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/internal/types"
)

// The people of a tenant (ST-DECL-EN29): the roles that a member can hold, and the permission that gives each.

// membersPath is the path of the members in the declaration.
const membersPath = "tenancy.members"

// The bounds of the numbers of the members (ST-DECL-INV122).
const (
	minSignInWithin, maxSignInWithin     = time.Minute, 24 * time.Hour
	minInvitationLife, maxInvitationLife = time.Hour, 168 * time.Hour
	// maxAdminClaimWait is MaxAdminClaimWait of the package tenant of the runtime library.
	maxAdminClaimWait  = 336 * time.Hour
	maxRecoveryWait    = 720 * time.Hour
	maxOpenInvitations = 1_000
	maxTenantMembers   = 10_000
	// maxMemberRoles is the most roles beside the admin role: one member can then hold the admin role too.
	maxMemberRoles   = 32
	maxRoleLabelSize = 100
)

func membersFault(category, path, found, format string, args ...any) ValidationError {
	return ValidationError{Category: category, Rule: "tenant-members", Path: path, Found: found, Message: fmt.Sprintf(format, args...)}
}

// declaredMembers gives the members of a declaration, or nil.
func declaredMembers(service *types.ServiceDeclaration) *types.TenantMembers {
	if service.Tenancy == nil {
		return nil
	}
	return service.Tenancy.Members
}

// rolePath gives the path of a role in the declaration.
func rolePath(role string) string { return membersPath + ".roles." + role }

// validateMembers holds the members to the parts of ST-DECL-INV121 and ST-DECL-INV122 that need no schema: they come
// with a tenant provisioning only, name the permission, one role or more and the permission of the admin role, no role is
// one that the runtime or another part of the provisioning writes, and each number is in its range.
func validateMembers(service *types.ServiceDeclaration) []ValidationError {
	if service.Tenancy == nil || service.Tenancy.Members == nil {
		return nil
	}
	members := service.Tenancy.Members
	if service.Tenancy.Provisioning == nil {
		return []ValidationError{membersFault("service", membersPath, "", "the members of a tenant need a pooled tenancy with its tenant provisioning, and this service has none; bind authorization and declare tenancy.kind: pooled, or remove tenancy.members")}
	}
	var faults []ValidationError
	fault := func(path, found, format string, args ...any) {
		faults = append(faults, membersFault("service", path, found, format, args...))
	}
	for _, part := range []struct{ key, value, what, example string }{
		{"permission", members.Permission, "the permission that lets a member manage the others", "manage_members"},
		{"admin_given_by", members.AdminGivenBy, "the permission that gives the admin role, which only the admin relation reaches", "manage_admins"},
	} {
		if part.value == "" {
			fault(membersPath+"."+part.key, "", "the members name no %s; add %s.%s, such as %s", part.what, membersPath, part.key, part.example)
		}
	}
	if len(members.Roles) == 0 || len(members.Roles) > maxMemberRoles {
		fault(membersPath+".roles", strconv.Itoa(len(members.Roles)), "the members declare %d roles; declare 1 to %d, each a relation of the resource type of the provisioning, such as editor", len(members.Roles), maxMemberRoles)
	}
	provisioning := service.Tenancy.Provisioning
	for _, role := range sortedKeys(members.Roles) {
		switch {
		case role == provisioning.Admin:
			fault(rolePath(role), role, "the role %s is the admin relation of the tenant provisioning, which is a role already; remove it here, and name who gives it in %s.admin_given_by", role, membersPath)
		case role == provisioning.Operator || role == provisioning.Opener:
			fault(rolePath(role), role, "the role %s is the relation of the operators or of the people who may open a tenant, and a member of one tenant must not give it; name a relation of its own", role)
		case role == tenantRelationName || role == "service" || strings.HasPrefix(role, "worker_"):
			fault(rolePath(role), role, "the role %s is a relation that the runtime writes itself; name another relation", role)
		}
		label := members.Roles[role].Label
		if len(label) > maxRoleLabelSize || strings.TrimSpace(label) != label || strings.ContainsFunc(label, func(r rune) bool { return r < ' ' || r == 0x7f }) {
			fault(rolePath(role)+".label", label, "the label of the role %s has a control character, a space at an end, or more than %d bytes", role, maxRoleLabelSize)
		}
	}
	if wait, err := time.ParseDuration(members.Wait()); err != nil || wait < 0 || wait > maxRecoveryWait || wait%time.Second != 0 {
		fault(membersPath+".recovery_wait", members.RecoveryWait, "the wait of a recovery is from 0s, which is no wait, to 720h, in whole seconds, and the declaration states %q", members.RecoveryWait)
	}
	if members.Join != nil {
		domain, directory := members.Join.Domain, members.Join.Directory
		if domain == nil && directory == nil {
			fault(membersPath+".join", "", "the join names no way; add %s.join.domain.roles with the roles that a domain may give, %s.join.directory.roles with those that a directory may give, or remove %s.join", membersPath, membersPath, membersPath)
		}
		if domain != nil {
			faults = append(faults, joinFaults(members, provisioning.Admin, "domain", domain.Roles)...)
			if wait, err := time.ParseDuration(domain.ClaimWait()); err != nil || wait < 0 || wait > maxAdminClaimWait || wait%time.Second != 0 {
				fault(membersPath+".join.domain.admin_claim_wait", domain.AdminClaimWait, "the wait of a claim of the admin role is from 0s to 336h, in whole seconds, and the declaration states %q", domain.AdminClaimWait)
			}
		}
		if directory != nil {
			faults = append(faults, joinFaults(members, provisioning.Admin, "directory", directory.Roles)...)
		}
	}
	return append(faults, invitationFaults(membersPath, members.RecentSignIn, members.InvitationLife, []invitationCount{{"open_invitations", members.Open(), maxOpenInvitations}, {"max_members", members.Most(), maxTenantMembers}})...)
}

// invitationCount is one number of the members or of the guests, from 1 to high.
type invitationCount struct {
	key     string
	n, high int
}

// invitationFaults holds the demand of a recent sign-in, the life of an invitation and counts, which the members and the
// guests of a tenant state alike at path (ST-DECL-INV122).
func invitationFaults(path string, recent types.RecentSignIn, life string, counts []invitationCount) []ValidationError {
	var faults []ValidationError
	fault := func(path, found, format string, args ...any) {
		faults = append(faults, membersFault("service", path, found, format, args...))
	}
	for _, d := range []struct {
		path, stated, value string
		low, high           time.Duration
		text                string
	}{
		{path + ".recent_sign_in.within", recent.Within, recent.Age(), minSignInWithin, maxSignInWithin, "the age of a recent sign-in is from 1m to 24h, in whole seconds"},
		{path + ".invitation_life", life, cmp.Or(life, types.DefaultInvitationLife), minInvitationLife, maxInvitationLife, "the life of an invitation is from 1h to 168h, in whole seconds"},
	} {
		if value, err := time.ParseDuration(d.value); err != nil || value < d.low || value > d.high || value%time.Second != 0 {
			fault(d.path, d.stated, "%s, and the declaration states %q", d.text, d.stated)
		}
	}
	for _, n := range counts {
		if n.n < 1 || n.n > n.high {
			fault(path+"."+n.key, strconv.Itoa(n.n), "%s is from 1 to %d", n.key, n.high)
		}
	}
	proof := path + ".recent_sign_in.proof"
	switch {
	case recent.ProofClaim() != types.SignInByAuthTime && recent.ProofClaim() != types.SignInByIssuedAt:
		fault(proof, recent.Proof, "the proof %q of a recent sign-in is not auth_time or issued_at", recent.Proof)
		faults[len(faults)-1].Allowed = []string{types.SignInByAuthTime, types.SignInByIssuedAt}
	case recent.ProofClaim() == types.SignInByIssuedAt && strings.TrimSpace(recent.Reason) == "":
		fault(path+".recent_sign_in.reason", "", "the proof issued_at takes the age of the token, and a thief who can renew a token passes it; state the reason in recent_sign_in.reason, or take the proof auth_time")
	}
	return faults
}

// joinFaults holds one way to join to the declared roles: it names one or more, each once, and never the admin role, so
// nobody becomes an administrator of a tenant by a way that no member decides for the one person.
func joinFaults(members *types.TenantMembers, admin, name string, roles []string) []ValidationError {
	path := membersPath + ".join." + name + ".roles"
	if len(roles) == 0 {
		return []ValidationError{membersFault("service", path, "", "the way %s to join names no role; add one or more of tenancy.members.roles", name)}
	}
	var faults []ValidationError
	for i, role := range roles {
		_, declared := members.Roles[role]
		at := path + "[" + strconv.Itoa(i) + "]"
		switch {
		case role == admin:
			faults = append(faults, membersFault("service", at, role, "the way %s to join gives the admin role %s; an administrator raises each person by hand, so name another role", name, role))
		case !declared:
			f := membersFault("service", at, role, "the way %s to join gives the role %q, which is not one of tenancy.members.roles", name, role)
			f.Allowed = sortedKeys(members.Roles)
			faults = append(faults, f)
		case slices.Contains(roles[:i], role):
			faults = append(faults, membersFault("service", at, role, "the way %s to join names the role %s two times; remove one", name, role))
		}
	}
	return faults
}

// validateMembersServed refuses the members in a service with no entity, no command and no query: the verifier of such a
// service is not the one of the runtime data path, so it reads no time of the sign-in (ST-DECL-INV122).
func validateMembersServed(service *types.ServiceDeclaration, facts Facts) []ValidationError {
	if declaredMembers(service) == nil || facts.RuntimeData || facts.ComponentsUnresolved {
		return nil
	}
	return []ValidationError{membersFault("service", membersPath, "", "the service has no entity, no command and no query, so it is not on the runtime data path, and its verifier reads no time of the sign-in; remove tenancy.members, or declare an entity, a command or a query")}
}

// checkMembersSchema holds the members to the schema (ST-DECL-INV121). Each role is a relation of the resource type of the
// provisioning that admits one person and nothing else, and it reaches nothing that is of the whole service. Only the admin
// relation reaches the permission of the admin role. And each person who may give a role holds each permission that the
// role reaches, so nobody can give more than they have, also to themselves.
func checkMembersSchema(service *types.ServiceDeclaration, schema *AuthzSchema, definition schemaDefinition) []ValidationError {
	members := declaredMembers(service)
	if members == nil {
		return nil
	}
	provisioning := service.Tenancy.Provisioning
	resourceType, subjectType := provisioning.ResourceType, service.Authorization.SubjectFromIdentity
	var faults []ValidationError
	fault := func(path, found string, allowed []string, format string, args ...any) {
		f := membersFault("authorization", path, found, format, args...)
		f.Allowed = allowed
		faults = append(faults, f)
	}
	// good tells whether the schema has the permission and it is one that the members may name.
	good := func(path, permission string) bool {
		switch {
		case permission == "":
			return false // validateMembers names it.
		case permission == types.PermissionPublic:
			fault(path, permission, nil, "the members name the permission public, so each person could change the members of each tenant; name a permission of %s", resourceType)
		case !definition.permissions[permission]:
			fault(path, permission, sortedKeys(definition.permissions), "the members name the permission %q, which the resource type %s of the schema %s lacks; add it, such as permission %s = %s", permission, resourceType, schema.Path, permission, provisioning.Admin)
		case schema.reachesWildcard(resourceType, permission):
			fault(path, permission, nil, "the members name the permission %q, which reaches a wildcard subject of the schema %s, so each person would hold it", permission, schema.Path)
		default:
			return true
		}
		return false
	}
	good(membersPath+".permission", members.Permission)
	if members.View != "" && members.View != members.Permission {
		good(membersPath+".view", members.View)
	}
	if path := membersPath + ".admin_given_by"; good(path, members.AdminGivenBy) {
		if givers, ok := schema.giversOf(resourceType, members.AdminGivenBy); !ok || len(givers) != 1 || givers[0].relation != provisioning.Admin {
			names := make([]string, len(givers))
			for i, g := range givers {
				names[i] = g.String()
			}
			fault(path, members.AdminGivenBy, nil, "the permission %s gives the admin role, and in the schema %s it is reached by %s; only an administrator makes another one, so declare permission %s = %s", members.AdminGivenBy, schema.Path, strings.Join(names, " and "), members.AdminGivenBy, provisioning.Admin)
		}
	}
	// What is of the whole service and never of one tenant.
	global := map[string]string{}
	for _, permission := range []string{provisioning.Provision, provisioning.Retire, listTenantsPermission} {
		global[permission] = "manages the tenants of the service"
	}
	if self := provisioning.SelfService; self != nil {
		global[self.Permission] = "opens a tenant"
	}
	for _, role := range sortedKeys(members.Roles) {
		path := rolePath(role)
		if role == provisioning.Admin {
			continue // validateMembers refuses it.
		}
		if !hasRelation(definition, role) {
			fault(path, role, sortedKeys(definition.relations), "the members declare the role %q, which is no relation of the resource type %s of the schema %s; add it, such as relation %s: %s", role, resourceType, schema.Path, role, subjectType)
			continue
		}
		if !schema.cleanRelation(resourceType, role, subjectType) {
			fault(path, role, nil, "the role %s is a relation that does not admit one %s and nothing else, so a wildcard, a group or a condition could hold it with no row in the list of members; declare relation %s: %s", role, subjectType, role, subjectType)
			continue
		}
		reached := false
		for _, permission := range sortedKeys(global) {
			if definition.permissions[permission] && schema.expandPermission(resourceType, permission).leaves[resourceType+"#"+role] {
				fault(path, role, nil, "the role %s reaches the permission %s of the schema %s, which %s, so a member of one tenant would give power over others; take %s out of %s", role, permission, schema.Path, global[permission], role, permission)
				reached = true
				break
			}
		}
		givenBy, givenPath := members.GivenBy(role), path+".given_by"
		if reached || (members.Roles[role].GivenBy != "" && !good(givenPath, givenBy)) || !definition.permissions[givenBy] {
			continue
		}
		givers, ok := schema.giversOf(resourceType, givenBy)
		if !ok {
			fault(givenPath, givenBy, nil, "the permission %s gives the role %s, and STEGO cannot read who reaches it in the schema %s; write it as a union of relations", givenBy, role, schema.Path)
			continue
		}
		for _, g := range givers {
			if relation := schema.limitedGrant(resourceType, g); relation != "" {
				fault(givenPath, givenBy, nil, "%s of the schema %s reaches %s, so it gives the role %s, and a grant of %s can have a condition or an end time, which a role has not: a person could then give for good what they have for a time. Take %s out of %s, and give the temporary right on the things themselves, not on giving roles", g, schema.Path, givenBy, role, relation, g, givenBy)
				break
			}
			if lacks := schema.uncovered(resourceType, g, role); len(lacks) > 0 {
				fault(givenPath, givenBy, nil, "%s of the schema %s reaches %s, so it gives the role %s, and STEGO cannot prove that it holds %s, which the role reaches: a person could then give more than they have. Add %s there with +, or name another permission in %s", g, schema.Path, givenBy, role, strings.Join(lacks, " and "), g, givenPath)
				break
			}
		}
	}
	return faults
}

// MemberGivers gives the roles, the admin role among them, that reach the permission that gives role, in order, when no
// other relation and no arrow reaches it, and else none. The runtime then holds a caller who lost such a role a moment ago
// to the list of members (ST-SUP-RP04-LC15).
func MemberGivers(service *types.ServiceDeclaration, schema *AuthzSchema, role string) []string {
	members := declaredMembers(service)
	if members == nil || schema == nil || service.Tenancy.Provisioning == nil {
		return nil
	}
	provisioning := service.Tenancy.Provisioning
	givenBy := members.AdminGivenBy
	if role != provisioning.Admin {
		givenBy = members.GivenBy(role)
	}
	givers, ok := schema.giversOf(provisioning.ResourceType, givenBy)
	if !ok {
		return nil
	}
	var roles []string
	for _, g := range givers {
		if _, declared := members.Roles[g.relation]; !declared && g.relation != provisioning.Admin {
			return nil
		}
		roles = append(roles, g.relation)
	}
	slices.Sort(roles)
	return roles
}

// FormerRoles gives, in order, each relation of the resource type of the provisioning that can have been a role of an
// earlier release: one that still admits a person and is no declared role. The operator and the opener relation are among
// them: a role is a grant in one tenant, and the grants of these two are on the service as a whole, so taking an old role
// takes no operator away. The runtime takes such a role from a person at the provider too, when the list of members takes
// it.
func FormerRoles(service *types.ServiceDeclaration, schema *AuthzSchema) []string {
	members := declaredMembers(service)
	if members == nil || schema == nil || service.Tenancy.Provisioning == nil {
		return nil
	}
	p := service.Tenancy.Provisioning
	var former []string
	for _, name := range sortedKeys(schema.definitions[p.ResourceType].relations) {
		if _, declared := members.Roles[name]; declared || name == p.Admin || name == tenantRelationName ||
			strings.HasPrefix(name, "worker_") || !schema.admitsPerson(p.ResourceType, name, service.Authorization.SubjectFromIdentity) {
			continue
		}
		former = append(former, name)
	}
	return former
}

// admitsPerson tells whether the relation of the type admits one plain subject of subjectType, whatever else it admits.
func (s *AuthzSchema) admitsPerson(typeName, relation, subjectType string) bool {
	return slices.ContainsFunc(s.definitions[typeName].subjects[relation], func(subject schemaSubject) bool {
		return subject.namespace == subjectType && !subject.wildcard && (subject.relation == "" || subject.relation == "...")
	})
}
