package restapi

import (
	"maps"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/generator/tenancy"
	"github.com/910-software-solutions/stego/internal/types"
)

// memberTag is the tag of the operations of the members of a tenant in the document.
const memberTag = "members"

// memberOperations gives the operations with which the members of a tenant invite, list, give roles, remove and leave, by
// their path, for a service that declares tenancy.members (ST-SUP-RC27-OC22 to ST-SUP-RC27-OC25). Each one but the
// acceptance is an operation of the tenant that Stego-Tenant selects, so requireTenant completes them; the acceptance is
// not in the map, because who accepts belongs to no tenant yet.
func memberOperations(basePath string, m *types.TenantMembers, admin string) (tenant, own map[string]map[string]openAPIOperation) {
	if m == nil {
		return nil, nil
	}
	base := strings.TrimSuffix(basePath, "/")
	text := func(description string) openAPISchema { return openAPISchema{Type: "string", Description: description} }
	at := func(description string) openAPISchema {
		return openAPISchema{Type: "string", Format: "date-time", Description: description}
	}
	declared := slices.Sorted(maps.Keys(m.Roles))
	all := append([]string{admin}, declared...)
	slices.Sort(all)
	list := func(items openAPISchema, description string) openAPISchema {
		return openAPISchema{Type: "array", Items: &items, Description: description}
	}
	object := func(required []string, properties map[string]openAPISchema) openAPISchema {
		return openAPISchema{Type: "object", Required: required, Properties: properties}
	}
	role := object([]string{"role"}, map[string]openAPISchema{"role": text("The name of the role, which a request gives"), "label": text("The declared name of the role for people, when there is one")})
	roles := list(role, "The roles, in order of their names")
	person := text("The opaque ID of the person, which the list of members gives")
	invitation := text("The ID of the invitation, which opens nothing")
	page := func(item openAPISchema) openAPISchema {
		return object([]string{"items"}, map[string]openAPISchema{"items": {Type: "array", Items: &item}, "next_cursor": text("The cursor of the next page, when there is one")})
	}
	recent := "problem code auth.sign_in_not_recent: the sign-in of the caller is older than the service asks for, or the token does not tell its time. " +
		"The WWW-Authenticate header has the error insufficient_user_authentication and max_age (RFC 9470); behind the browser backend the body has login_url"
	operation := func(summary, id string, recentSignIn bool, success string, answer openAPISchema, refusals map[string]string) openAPIOperation {
		op := openAPIOperation{Summary: summary, OperationID: id, Tags: []string{memberTag}, Responses: map[string]openAPIResponse{
			success: {Description: "Done", Content: jsonContent(answer)},
			"400":   {Description: "Bad request"}, "401": {Description: "Unauthorized"}, "404": {Description: "Not found: the caller may not do this"},
			"500": {Description: "Internal error"}, "503": {Description: "Service unavailable: send the request again after Retry-After"},
		}}
		if recentSignIn {
			refusals["401"] = recent
		}
		for status, text := range refusals {
			response := op.Responses[status]
			if response.Description != "" {
				text = response.Description + "; " + text
			}
			response.Description = text
			op.Responses[status] = response
		}
		return op
	}
	change := func(op openAPIOperation, body *openAPISchema) openAPIOperation {
		op.Parameters = append(op.Parameters,
			openAPIParam{Name: "Idempotency-Key", In: "header", Required: true, Description: "A structured string that holds a key, such as a quoted UUID; a second request with the same key changes nothing more", Schema: openAPISchema{Type: "string"}},
			preferParam("wait=N: wait at most N seconds until the change of the grants is written (RFC 7240)"))
		if body != nil {
			op.RequestBody = &openAPIRequestBody{Required: true, Content: jsonContent(*body)}
		}
		return op
	}
	names := func(of []string, description string) openAPISchema {
		return list(openAPISchema{Type: "string", Enum: of}, description)
	}
	asked := object([]string{"roles"}, map[string]openAPISchema{"roles": names(declared, "1 to 8 roles that the invited person gets, each one that the caller may give; the admin role is not one of them")})
	secret := openAPISchema{Type: "string", Format: "password", Sensitive: true, Description: "The secret of the invitation, in this first answer only. The app puts it in the part of a link after #, and gives the link to one person"}
	invited := object([]string{"invitation_id", "roles", "expires_at", "secret_shown"}, map[string]openAPISchema{"invitation_id": invitation, "roles": roles,
		"expires_at": at("The end of the invitation"), "secret": secret, "secret_shown": {Type: "boolean", Description: "False for a replay, whose answer has no secret: withdraw this invitation and make a new one"}})
	listed := object([]string{"invitation_id", "roles", "inviter", "made_at", "expires_at"}, map[string]openAPISchema{"invitation_id": invitation, "roles": roles,
		"inviter": text("The opaque ID of the member who made it"), "made_at": at("The time of the invitation"), "expires_at": at("The end of the invitation")})
	member := object([]string{"person", "roles", "member_since"}, map[string]openAPISchema{"person": person, "roles": roles, "member_since": at("The time when the person became a member"),
		"invitation_id": text("The ID of the invitation that the person accepted, when they came with one"), "me": {Type: "boolean", Description: "True for the caller"}})
	set := object([]string{"person", "roles"}, map[string]openAPISchema{"person": person, "roles": names(all, "1 to 8 roles: exactly the roles that the person then has")})
	removed := object([]string{"person"}, map[string]openAPISchema{"person": person})
	changed := object([]string{"person", "roles"}, map[string]openAPISchema{"person": person, "roles": roles})
	state := object([]string{"invitation_id", "state"}, map[string]openAPISchema{"invitation_id": invitation, "state": {Type: "string", Enum: []string{"accepted", "expired", "withdrawn"}}})
	one := object([]string{"tenant_id"}, map[string]openAPISchema{"tenant_id": {Type: "string"}})
	const lastAdmin = "Conflict: problem code member.last_admin, the tenant would have no administrator"

	invitations := map[string]openAPIOperation{
		"get": operation("List the open invitations of the tenant", "listTenantInvitations", false, "200", page(listed), nil),
		"post": change(operation("Invite a person to the tenant with roles", "inviteTenantMember", true, "201", invited,
			map[string]string{"409": "Conflict: problem code invitation.limit, the tenant has as many open invitations as it may"}), &asked),
	}
	withdraw := change(operation("End an open invitation", "withdrawTenantInvitation", false, "200", state, nil), nil)
	withdraw.Parameters = append([]openAPIParam{{Name: "id", In: "path", Required: true, Description: "The ID of the invitation", Schema: openAPISchema{Type: "string", Format: "uuid"}}}, withdraw.Parameters...)
	members := operation("List the members of the tenant", "listTenantMembers", false, "200", page(member), nil)
	members.Parameters = []openAPIParam{{Name: "limit", In: "query", Description: "The most members of the page, at most 200", Schema: openAPISchema{Type: "integer", Format: "int32"}},
		{Name: "cursor", In: "query", Description: "The next_cursor of the page before", Schema: openAPISchema{Type: "string"}}}
	tenant = map[string]map[string]openAPIOperation{
		base + tenancy.InvitationsPath:        invitations,
		base + tenancy.WithdrawInvitationPath: {"post": withdraw},
		base + tenancy.MembersPath:            {"get": members},
		base + tenancy.SetMemberRolesPath: {"post": change(operation("Set the roles of a member", "setTenantMemberRoles", true, "200", changed,
			map[string]string{"404": "the person is no member", "409": lastAdmin}), &set)},
		base + tenancy.RemoveMemberPath: {"post": change(operation("Remove a member from the tenant", "removeTenantMember", true, "200", changed,
			map[string]string{"404": "the person is no member", "409": lastAdmin}), &removed)},
		base + tenancy.LeaveTenantPath: {"post": change(operation("Leave the tenant", "leaveTenant", false, "200", one, map[string]string{"409": lastAdmin}), nil)},
	}
	accept := operation("Accept an invitation and become a member of its tenant", "acceptTenantInvitation", false, "200", one, map[string]string{
		"409": "Conflict: problem code member.exists, the caller is a member already, or member.limit, the tenant or the caller has as many members or tenants as it may; the invitation stays open"})
	accept.Responses["404"] = openAPIResponse{Description: "Not found: problem code invitation.not_valid, the one answer to each secret that admits the caller to nothing"}
	accept.Parameters = []openAPIParam{preferParam("wait=N: wait at most N seconds until the grants of the caller are written (RFC 7240)")}
	accept.RequestBody = &openAPIRequestBody{Required: true, Content: jsonContent(object([]string{"secret"}, map[string]openAPISchema{
		"secret": {Type: "string", Format: "password", WriteOnly: true, Sensitive: true, Description: "The secret of the invitation. It goes in the body only, never in a path or a query"}}))}
	own = map[string]map[string]openAPIOperation{base + tenancy.AcceptInvitationPath: {"post": accept}}
	domainRoles := slices.Sorted(slices.Values(m.DomainRoles()))
	if len(domainRoles) == 0 {
		return tenant, own
	}
	member.Properties["domain_id"] = text("The ID of the domain by which the person joined, when they came with one")

	domainID := text("The ID of the domain, which never changes")
	titleLength := 100
	title := openAPISchema{Type: "string", MaxLength: &titleLength, Description: "The text that a person of the company sees before they join, at most 100 bytes"}
	record := object([]string{"type", "name", "value"}, map[string]openAPISchema{"type": {Type: "string", Enum: []string{"TXT"}}, "name": text("The name of the record"),
		"value": text("The text of the record. It is no secret, and it must stay: the domain ends when it is not seen for seven days")})
	domain := object([]string{"domain_id", "domain", "state", "role", "made_by", "made_at"}, map[string]openAPISchema{"domain_id": domainID, "domain": text("The domain, in ASCII"),
		"state": {Type: "string", Enum: []string{"ended", "pending", "proved"}}, "role": role, "title": title, "record": record,
		"made_by": text("The opaque ID of the member who added it"), "made_at": at("The time when it was added"), "proved_at": at("The time of the proof"),
		"seen_at": at("The last time that the record was there"), "missing": {Type: "boolean", Description: "True when the record was not there at the last check: nobody joins until it is there again"},
		"ended_at": at("The time of the end"), "end_cause": {Type: "string", Enum: []string{"administrator", "not_proved", "record_gone"}}})
	checked := object(domain.Required, maps.Clone(domain.Properties))
	checked.Required = append(slices.Clone(checked.Required), "sight")
	checked.Properties["sight"] = openAPISchema{Type: "string", Enum: []string{"missing", "seen", "unknown"}, Description: "What this check saw. unknown: DNS gave no answer, so nothing changed"}
	domainRole := openAPISchema{Type: "string", Enum: domainRoles, Description: "The role of each person who joins by the domain"}
	added := object([]string{"domain", "role"}, map[string]openAPISchema{"domain": text("The domain, such as example.com. It covers no subdomain"), "role": domainRole, "title": title})
	setTo := object([]string{"role"}, map[string]openAPISchema{"role": domainRole, "title": title})
	of := func(op openAPIOperation) openAPIOperation {
		op.Parameters = append([]openAPIParam{{Name: "id", In: "path", Required: true, Description: "The ID of the domain", Schema: openAPISchema{Type: "string", Format: "uuid"}}}, op.Parameters...)
		return op
	}
	const noDomain = "the tenant has no such live domain"
	tenant[base+tenancy.DomainsPath] = map[string]openAPIOperation{
		"get": operation("List the domains of the tenant", "listTenantDomains", false, "200", page(domain), nil),
		"post": change(operation("Add a domain, whose record proves it", "addTenantDomain", true, "201", domain,
			map[string]string{"409": "Conflict: problem code domain.exists, the tenant has the domain, or domain.limit, it has as many as it may"}), &added),
	}
	tenant[base+tenancy.CheckDomainPath] = map[string]openAPIOperation{"post": of(change(operation("Look the record of a domain up now", "checkTenantDomain", false, "200", checked,
		map[string]string{"404": noDomain, "409": "Conflict: problem code domain.limit, the domain is proved for as many tenants as it may be"}), nil))}
	tenant[base+tenancy.SetDomainPath] = map[string]openAPIOperation{"post": of(change(operation("Set the role and the title of a domain, for who joins from then on", "setTenantDomain", true, "200", domain,
		map[string]string{"404": noDomain}), &setTo))}
	tenant[base+tenancy.EndDomainPath] = map[string]openAPIOperation{"post": of(change(operation("End a domain. The members who came by it stay", "endTenantDomain", false, "200", domain,
		map[string]string{"404": noDomain}), nil))}

	joinable := operation("List the tenants that the caller may join by the company domain of their sign-in", "listJoinableTenants", false, "200",
		object([]string{"items"}, map[string]openAPISchema{"items": list(object([]string{"tenant_id", "domain", "role"}, map[string]openAPISchema{"tenant_id": {Type: "string"}, "title": title,
			"domain": text("The domain that the sign-in of the caller proves"), "role": role}), "Empty when the sign-in proves no domain. It makes no membership")}), nil)
	delete(joinable.Responses, "404")
	join := operation("Join a tenant that proved the company domain of the caller", "joinTenant", false, "200", one, map[string]string{
		"409": "Conflict: problem code member.limit, the tenant or the caller has as many members or tenants as it may"})
	join.Responses["404"] = openAPIResponse{Description: "Not found: problem code join.not_open, the one answer for each tenant that does not admit the caller"}
	join.Parameters = accept.Parameters
	join.RequestBody = &openAPIRequestBody{Required: true, Content: jsonContent(object([]string{"tenant_id"}, map[string]openAPISchema{"tenant_id": {Type: "string"}}))}
	own[base+tenancy.JoinableTenantsPath] = map[string]openAPIOperation{"get": joinable}
	own[base+tenancy.JoinPath] = map[string]openAPIOperation{"post": join}
	return tenant, own
}

// preferParam gives the header Prefer of a change of the grants.
func preferParam(description string) openAPIParam {
	return openAPIParam{Name: "Prefer", In: "header", Description: description, Schema: openAPISchema{Type: "string"}}
}
