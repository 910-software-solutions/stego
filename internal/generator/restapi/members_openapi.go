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
	account := openAPISchema{Type: "string", Format: "uuid", Description: "The account of the person, which the list of members gives"}
	invitation := text("The ID of the invitation, which opens nothing")
	page := func(item openAPISchema) openAPISchema {
		return object([]string{"items"}, map[string]openAPISchema{"items": {Type: "array", Items: &item}, "next_cursor": text("The cursor of the next page, when there is one")})
	}
	operation := func(summary, id string, recentSignIn bool, success string, answer openAPISchema, refusals map[string]string) openAPIOperation {
		return peopleOperation(memberTag, summary, id, recentSignIn, success, answer, refusals)
	}
	change := peopleChange
	names := func(of []string, description string) openAPISchema {
		return list(openAPISchema{Type: "string", Enum: of}, description)
	}
	asked := object([]string{"roles"}, map[string]openAPISchema{"roles": names(declared, "1 to 8 roles that the invited person gets, each one that the caller may give; the admin role is not one of them")})
	secret := openAPISchema{Type: "string", Format: "password", Sensitive: true, Description: "The secret of the invitation, in this first answer only. The app puts it in the part of a link after #, and gives the link to one person"}
	invited := object([]string{"invitation_id", "roles", "expires_at", "secret_shown"}, map[string]openAPISchema{"invitation_id": invitation, "roles": roles,
		"expires_at": at("The end of the invitation"), "secret": secret, "secret_shown": {Type: "boolean", Description: "False for a replay, whose answer has no secret: withdraw this invitation and make a new one"}})
	listed := object([]string{"invitation_id", "roles", "inviter", "made_at", "expires_at"}, map[string]openAPISchema{"invitation_id": invitation, "roles": roles,
		"inviter": openAPISchema{Type: "string", Format: "uuid", Description: "The account of the member who made it"}, "made_at": at("The time of the invitation"), "expires_at": at("The end of the invitation")})
	member := object([]string{"account", "roles", "member_since"}, map[string]openAPISchema{"account": account, "roles": roles, "member_since": at("The time when the person became a member"),
		"invitation_id": text("The ID of the invitation that the person accepted, when they came with one"), "me": {Type: "boolean", Description: "True for the caller"}})
	set := object([]string{"account", "roles"}, map[string]openAPISchema{"account": account, "roles": names(all, "1 to 8 roles: exactly the roles that the person then has")})
	removed := object([]string{"account"}, map[string]openAPISchema{"account": account})
	changed := object([]string{"account", "roles"}, map[string]openAPISchema{"account": account, "roles": roles})
	state := object([]string{"invitation_id", "state"}, map[string]openAPISchema{"invitation_id": invitation, "state": {Type: "string", Enum: []string{"accepted", "expired", "withdrawn"}}})
	one := object([]string{"tenant_id"}, map[string]openAPISchema{"tenant_id": {Type: "string"}})
	recoverAsked := object([]string{"account"}, map[string]openAPISchema{"account": account})
	recovery := object([]string{"recovery_id", "account", "ready_at", "expires_at", "secret_shown"}, map[string]openAPISchema{
		"recovery_id": text("The ID of the recovery, which opens nothing"), "account": account,
		"ready_at": at("The time from which the recovery is good: now, or after the wait of the service"), "expires_at": at("The end of the recovery, 24 hours after ready_at"),
		"secret":       {Type: "string", Format: "password", Sensitive: true, Description: "The secret of the recovery, in this first answer only. Who has it can become this person, so give it to that person alone, by a way that you trust"},
		"secret_shown": {Type: "boolean", Description: "False for a replay, whose answer has no secret: make a new recovery, which ends this one"}})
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
		base + tenancy.MakeRecoveryPath: {"post": change(operation("Make a recovery for a member who lost their sign-in", "recoverTenantMember", true, "201", recovery, map[string]string{
			"404": "only an administrator of the tenant may, and the person must be a member",
			"409": "Conflict: problem code account.not_recoverable, the account belongs to another tenant too or holds a permission of the whole service, so only the operator can help; or member.company_sign_in, the domain or the directory of the tenant brought the member in, so the company gives the sign-in back"}), &recoverAsked)},
		base + tenancy.WithdrawRecoveryPath: {"post": change(operation("End the recovery for a member that is not used", "withdrawTenantMemberRecovery", false, "200", object([]string{"account", "recovery_id"},
			map[string]openAPISchema{"account": account, "recovery_id": text("The ID of the recovery that ended")}), map[string]string{"404": "only an administrator of the tenant may; or problem code recovery.not_valid, the member has no open recovery"}), &recoverAsked)},
	}
	restore := operation("Make the sign-in of the caller the one sign-in of the account of a recovery", "recoverMyAccount", true, "200", object([]string{"tenant_id", "account"},
		map[string]openAPISchema{"tenant_id": {Type: "string"}, "account": {Type: "string", Format: "uuid", Description: "The account that the sign-in opens now"}}), map[string]string{
		"409": "Conflict: problem code recovery.waits, the recovery is not good yet, account.sign_in_taken, the sign-in opens another account that is in use, account.not_recoverable or member.company_sign_in",
		"429": acceptLimitText})
	restore.Responses["404"] = openAPIResponse{Description: "Not found: problem code recovery.not_valid, the one answer to each secret that gives back no account"}
	restore.RequestBody = &openAPIRequestBody{Required: true, Content: jsonContent(object([]string{"secret"}, map[string]openAPISchema{
		"secret": {Type: "string", Format: "password", WriteOnly: true, Sensitive: true, Description: "The secret of the recovery. It goes in the body only, never in a path or a query"}}))}
	accept := operation("Accept an invitation and become a member of its tenant", "acceptTenantInvitation", false, "200", one, map[string]string{
		"409": "Conflict: problem code member.exists, the caller is a member already, or member.limit, the tenant or the caller has as many members or tenants as it may; the invitation stays open",
		"429": acceptLimitText})
	accept.Responses["404"] = openAPIResponse{Description: "Not found: problem code invitation.not_valid, the one answer to each secret that admits the caller to nothing"}
	accept.Parameters = []openAPIParam{preferParam("wait=N: wait at most N seconds until the grants of the caller are written (RFC 7240)")}
	accept.RequestBody = &openAPIRequestBody{Required: true, Content: jsonContent(object([]string{"secret"}, map[string]openAPISchema{
		"secret": {Type: "string", Format: "password", WriteOnly: true, Sensitive: true, Description: "The secret of the invitation. It goes in the body only, never in a path or a query"}}))}
	refuse := operation("Refuse the open recovery of the own account", "refuseMyRecovery", true, "200", object([]string{"tenant_id", "account"},
		map[string]openAPISchema{"tenant_id": {Type: "string"}, "account": {Type: "string", Format: "uuid"}}), map[string]string{})
	refuse.Responses["404"] = openAPIResponse{Description: "Not found: problem code recovery.not_valid, the account has no open recovery"}
	own = map[string]map[string]openAPIOperation{base + tenancy.AcceptInvitationPath: {"post": accept},
		base + tenancy.RecoverAccountPath: {"post": restore}, base + tenancy.RefuseRecoveryPath: {"post": refuse}}
	if m.Joins() {
		member.Properties["domain_id"] = text("The ID of the domain by which the person joined, when they came with one")
		member.Properties["by"] = openAPISchema{Type: "string", Enum: []string{"directory", "domain", "invitation"}, Description: "The way in which the person came in; not there for one whom the operator named"}
		joinOperations(memberDocument{base: base, prefer: accept.Parameters, admin: admin, role: role, roles: roles, account: account, member: one, operation: operation,
			change: change, page: page}, m, tenant, own)
	}
	return tenant, own
}

// preferParam gives the header Prefer of a change of the grants.
func preferParam(description string) openAPIParam {
	return openAPIParam{Name: "Prefer", In: "header", Description: description, Schema: openAPISchema{Type: "string"}}
}

// recentSignInText describes the refusal of a sign-in that is too old.
const recentSignInText = "problem code auth.sign_in_not_recent: the sign-in of the caller is older than the service asks for, or the token does not tell its time. " +
	"The WWW-Authenticate header has the error insufficient_user_authentication and max_age (RFC 9470); behind the browser backend the body has login_url"

// acceptLimitText describes the fixed limit of each caller on the acceptance of an invitation.
const acceptLimitText = "Too many requests: problem code rate.caller_limited, the caller tried more than 10 secrets in a minute"

// peopleOperation gives an operation of the members or of the shares of a tenant: recentSignIn tells that it needs a
// recent sign-in, and refusals describe the answers by their status.
func peopleOperation(tag, summary, id string, recentSignIn bool, success string, answer openAPISchema, refusals map[string]string) openAPIOperation {
	op := openAPIOperation{Summary: summary, OperationID: id, Tags: []string{tag}, Responses: map[string]openAPIResponse{
		success: {Description: "Done", Content: jsonContent(answer)},
		"400":   {Description: "Bad request"}, "401": {Description: "Unauthorized"}, "404": {Description: "Not found: the caller may not do this"},
		"500": {Description: "Internal error"}, "503": {Description: "Service unavailable: send the request again after Retry-After"},
	}}
	if recentSignIn {
		refusals["401"] = recentSignInText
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

// peopleChange makes op a change with an Idempotency-Key and with body, or with no body for nil.
func peopleChange(op openAPIOperation, body *openAPISchema) openAPIOperation {
	op.Parameters = append(op.Parameters,
		openAPIParam{Name: "Idempotency-Key", In: "header", Required: true, Description: "A structured string that holds a key, such as a quoted UUID; a second request with the same key changes nothing more", Schema: openAPISchema{Type: "string"}},
		preferParam("wait=N: wait at most N seconds until the change of the grants is written (RFC 7240)"))
	if body != nil {
		op.RequestBody = &openAPIRequestBody{Required: true, Content: jsonContent(*body)}
	}
	return op
}
