package restapi

import (
	"maps"
	"slices"

	"github.com/910-software-solutions/stego/internal/generator/tenancy"
	"github.com/910-software-solutions/stego/internal/types"
)

// memberDocument is what the operations of a join share with those of the members: the schemas of a role, an account and
// a joined tenant, and how an operation, a change and a page are written.
type memberDocument struct {
	base                         string
	prefer                       []openAPIParam
	admin                        string
	role, roles, account, member openAPISchema
	operation                    func(summary, id string, recentSignIn bool, success string, answer openAPISchema, refusals map[string]string) openAPIOperation
	change                       func(op openAPIOperation, body *openAPISchema) openAPIOperation
	page                         func(item openAPISchema) openAPISchema
}

func textSchema(description string) openAPISchema {
	return openAPISchema{Type: "string", Description: description}
}
func flagSchema(description string) openAPISchema {
	return openAPISchema{Type: "boolean", Description: description}
}
func countSchema(description string) openAPISchema {
	return openAPISchema{Type: "integer", Format: "int32", Description: description}
}
func timeSchema(description string) openAPISchema {
	return openAPISchema{Type: "string", Format: "date-time", Description: description}
}
func choiceSchema(description string, of ...string) openAPISchema {
	return openAPISchema{Type: "string", Enum: of, Description: description}
}
func listSchema(items openAPISchema, description string) openAPISchema {
	return openAPISchema{Type: "array", Items: &items, Description: description}
}
func objectSchema(required []string, properties map[string]openAPISchema) openAPISchema {
	return openAPISchema{Type: "object", Required: required, Properties: properties}
}

// withID gives op the path parameter id.
func withID(op openAPIOperation, description string) openAPIOperation {
	op.Parameters = append([]openAPIParam{{Name: "id", In: "path", Required: true, Description: description, Schema: openAPISchema{Type: "string", Format: "uuid"}}}, op.Parameters...)
	return op
}

// recordSchema is the TXT record that a person sets where the company keeps its DNS.
func recordSchema(value string) openAPISchema {
	return objectSchema([]string{"type", "name", "value"}, map[string]openAPISchema{"type": choiceSchema("The type of the record", "TXT"), "name": textSchema("The name of the record"),
		"value": textSchema(value)})
}

// joinOperations adds the operations with which the people of a company join a tenant, and those with which its
// administrators open it to them: by the domain of the company, by its directory, or by both. A join, and a proof, take no
// Stego-Tenant: their caller belongs to no tenant yet, or has a sign-in that does not open it now.
func joinOperations(d memberDocument, m *types.TenantMembers, tenant, own map[string]map[string]openAPIOperation) {
	title := textSchema("The text that a person of the company sees before they join, at most 100 bytes")
	longest := 100
	title.MaxLength = &longest
	joinable := d.operation("List the tenants that the caller may join by their company", "listJoinableTenants", false, "200",
		objectSchema([]string{"items"}, map[string]openAPISchema{"items": listSchema(objectSchema([]string{"tenant_id", "by", "roles"}, map[string]openAPISchema{"tenant_id": {Type: "string"},
			"by": choiceSchema("What admits the caller", "directory", "domain"), "title": title, "domain": textSchema("The domain that the sign-in of the caller proves, for a join by it"),
			"roles": d.roles}), "Empty when no tenant admits the caller. It makes no membership")}), nil)
	delete(joinable.Responses, "404")
	join := d.operation("Join a tenant that admits the company of the caller", "joinTenant", false, "200", d.member, map[string]string{
		"409": "Conflict: problem code member.limit, the tenant or the caller has as many members or tenants as it may"})
	join.Responses["404"] = openAPIResponse{Description: "Not found: problem code join.not_open, the one answer for each tenant that does not admit the caller"}
	join.Parameters = d.prefer
	join.RequestBody = &openAPIRequestBody{Required: true, Content: jsonContent(objectSchema([]string{"tenant_id"}, map[string]openAPISchema{"tenant_id": {Type: "string"}}))}
	own[d.base+tenancy.JoinableTenantsPath] = map[string]openAPIOperation{"get": joinable}
	own[d.base+tenancy.JoinPath] = map[string]openAPIOperation{"post": join}

	anySignIn := flagSchema("True when each sign-in of a member opens the tenant. False, the default: a member who came by the " +
		"domain or the directory of the company opens it with the sign-in of the company only")
	signIns := objectSchema([]string{"any_sign_in"}, map[string]openAPISchema{"any_sign_in": anySignIn})
	read := objectSchema([]string{"any_sign_in"}, map[string]openAPISchema{"any_sign_in": anySignIn, "notices": noticesSchema(d)})
	tenant[d.base+tenancy.CompanySignInPath] = map[string]openAPIOperation{
		"get": d.operation("Read which sign-ins open the tenant for the people of the company", "getCompanySignIn", false, "200", read, nil),
		"post": d.change(d.operation("Set which sign-ins open the tenant for the people of the company", "setCompanySignIn", true, "200", signIns, map[string]string{
			"409": "Conflict: problem code company_sign_in.not_yours, the caller has no sign-in of the company now and would lock themselves out"}), &signIns)}
	if roles := slices.Sorted(slices.Values(m.DomainRoles())); len(roles) > 0 {
		domainOperations(d, title, roles, tenant, own)
	}
	if roles := slices.Sorted(slices.Values(m.DirectoryRoles())); len(roles) > 0 {
		directoryOperations(d, roles, len(m.DomainRoles()) > 0, tenant)
	}
}

// noticesSchema is what the members of a tenant should know of the last 30 days.
func noticesSchema(d memberDocument) openAPISchema {
	return listSchema(objectSchema([]string{"event", "account", "at"}, map[string]openAPISchema{
		"event": choiceSchema("backup_became_admin: the backup person took over from the last administrator. admin_claimed: a member became the administrator by a proof of the domain. "+
			"sign_in_proved: another sign-in of an administrator opened the tenant for a day by such a proof", "admin_claimed", "backup_became_admin", "sign_in_proved"),
		"account": d.account, "domain": textSchema("The domain of the proof, when there was one"), "at": timeSchema("When it happened")}),
		"What the members should know of the last 30 days, the newest first; an app shows it to them")
}

func domainOperations(d memberDocument, title openAPISchema, roles []string, tenant, own map[string]map[string]openAPIOperation) {
	domain := objectSchema([]string{"domain_id", "domain", "state", "role", "made_by", "made_at"}, map[string]openAPISchema{"domain_id": textSchema("The ID of the domain, which never changes"),
		"domain": textSchema("The domain, in ASCII"), "state": choiceSchema("Only a proved domain admits people", "ended", "pending", "proved"), "role": d.role, "title": title,
		"record":  recordSchema("The text of the record. It is no secret, and it must stay: the domain ends when the record is not seen for some days"),
		"made_by": textSchema("The account of the member who added it"), "made_at": timeSchema("The time when it was added"), "proved_at": timeSchema("The time of the proof"),
		"seen_at": timeSchema("The last time that the record was there"), "missing": flagSchema("True when the record was not there at the last check: nobody joins until it is there again"),
		"ended_at": timeSchema("The time of the end"), "end_cause": choiceSchema("Why it ended", "administrator", "not_proved", "record_gone")})
	checked := objectSchema(append(slices.Clone(domain.Required), "sight"), maps.Clone(domain.Properties))
	checked.Properties["sight"] = choiceSchema("What this check saw. unknown: DNS gave no answer, so nothing changed", "missing", "seen", "unknown")
	role := choiceSchema("The role of each person who joins by the domain", roles...)
	added := objectSchema([]string{"domain", "role"}, map[string]openAPISchema{"domain": textSchema("The domain, such as example.com. It covers no subdomain"), "role": role, "title": title})
	setTo := objectSchema([]string{"role"}, map[string]openAPISchema{"role": role, "title": title})
	const id, noDomain = "The ID of the domain", "the tenant has no such live domain"
	tenant[d.base+tenancy.DomainsPath] = map[string]openAPIOperation{
		"get": d.operation("List the domains of the tenant", "listTenantDomains", false, "200", d.page(domain), nil),
		"post": d.change(d.operation("Add a domain, whose record proves it", "addTenantDomain", true, "201", domain,
			map[string]string{"409": "Conflict: problem code domain.exists, the tenant has the domain, or domain.limit, it has as many as it may"}), &added),
	}
	tenant[d.base+tenancy.CheckDomainPath] = map[string]openAPIOperation{"post": withID(d.change(d.operation("Look the record of a domain up now", "checkTenantDomain", false, "200", checked,
		map[string]string{"404": noDomain, "409": "Conflict: problem code domain.limit, the domain is proved for as many tenants as it may be"}), nil), id)}
	tenant[d.base+tenancy.SetDomainPath] = map[string]openAPIOperation{"post": withID(d.change(d.operation("Set the role and the title of a domain, for who joins from then on", "setTenantDomain", true, "200", domain,
		map[string]string{"404": noDomain}), &setTo), id)}
	tenant[d.base+tenancy.EndDomainPath] = map[string]openAPIOperation{"post": withID(d.change(d.operation("End a domain. The members who came by it stay", "endTenantDomain", false, "200", domain,
		map[string]string{"404": noDomain}), nil), id)}

	proof := objectSchema([]string{"proof_id", "tenant_id", "kind", "state"}, map[string]openAPISchema{"proof_id": textSchema("The ID of the proof"), "tenant_id": {Type: "string"},
		"kind":   choiceSchema("What the proof does. sign_in: this sign-in of an administrator opens the tenant for a day. admin: the caller becomes the administrator of a tenant that lost its last one", "admin", "sign_in"),
		"state":  choiceSchema("asked: the record is not there yet. waiting: it was seen, and the proof works from the time of at. done: it worked", "asked", "done", "waiting"),
		"record": recordSchema("The text of the record. It is no secret, and it can go after the proof"), "at": timeSchema("When a waiting proof works, or when the sign-in that a proof opened ends"),
		"expires_at": timeSchema("The end of the record")})
	const notOpen = "Not found: problem code join.not_open, the one answer for each tenant for which a proof of the caller would do nothing"
	ask := d.operation("Ask for the record that proves the domain of the company, as the way back into its tenant", "askCompanyProof", true, "201", proof, map[string]string{})
	ask.Responses["404"] = openAPIResponse{Description: notOpen}
	ask.RequestBody = &openAPIRequestBody{Required: true, Content: jsonContent(objectSchema([]string{"tenant_id", "domain"}, map[string]openAPISchema{"tenant_id": {Type: "string"},
		"domain": textSchema("A domain that the tenant proved before")}))}
	check := withID(d.operation("Look the record of a proof up now, and do what the proof is for when it is there", "checkCompanyProof", true, "200", proof, map[string]string{}), "The ID of the proof")
	check.Responses["404"] = openAPIResponse{Description: notOpen}
	check.Parameters = append(check.Parameters, d.prefer...)
	own[d.base+tenancy.CompanyProofPath] = map[string]openAPIOperation{"post": ask}
	own[d.base+tenancy.CheckCompanyProofPath] = map[string]openAPIOperation{"post": check}
	tenant[d.base+tenancy.RefuseClaimPath] = map[string]openAPIOperation{"post": withID(d.change(d.operation("Refuse the claim of another member to become the administrator", "refuseAdminClaim", false, "200",
		objectSchema([]string{"claim_id"}, map[string]openAPISchema{"claim_id": textSchema("The ID of the claim")}), map[string]string{"404": "there is no such claim that the caller may refuse"}), nil), "The ID of the claim")}
}

func directoryOperations(d memberDocument, roles []string, proofs bool, tenant map[string]map[string]openAPIOperation) {
	defaultRole := choiceSchema("The role of each person of the directory, beside those of their groups; empty for none", append([]string{""}, roles...)...)
	domainToo := flagSchema("True, the default: a proved domain of the tenant admits people beside the directory. False: the directory alone says who comes")
	givesAdmin := flagSchema("True when a group may give the admin role. False is the default")
	switches := objectSchema(nil, map[string]openAPISchema{"default_role": defaultRole, "domain_too": domainToo, "gives_admin": givesAdmin})
	secret := objectSchema([]string{"secret_id", "made_by", "made_at"}, map[string]openAPISchema{"secret_id": textSchema("The ID of the secret, which opens nothing"),
		"made_by": textSchema("The account of the member who made it"), "made_at": timeSchema("The time when it was made"), "used_at": timeSchema("The last time that the directory used it, to some minutes")})
	directory := objectSchema([]string{"directory_id", "issuer", "domain_too", "gives_admin", "made_by", "made_at", "people", "active", "waiting", "groups", "address", "token_address", "secrets"},
		map[string]openAPISchema{"directory_id": textSchema("The ID of the connection"), "issuer": textSchema("The sign-in provider of the people of the directory, which is that of the administrator who connected it"),
			"company": textSchema("The company at that provider, for one that signs in the people of more than one"), "default_role": d.role, "domain_too": domainToo, "gives_admin": givesAdmin,
			"made_by": textSchema("The account of the member who connected it"), "made_at": timeSchema("The time of the connection"),
			"matched_at": timeSchema("The first time that a person of the directory came in: from then on the external IDs are known to be right"),
			"people":     countSchema("The people whom the directory sent"), "active": countSchema("Those who may come in"), "waiting": countSchema("Those who may come in and did not yet"),
			"groups": countSchema("The groups that it sent"), "address": textSchema("The SCIM 2.0 address, which the administrator gives to their directory"),
			"token_address": textSchema("The OAuth 2.0 token address, for a directory that takes client credentials"), "secrets": listSchema(secret, "The live secrets, at most 2")})
	made := objectSchema([]string{"secret_id", "client_id", "secret_shown"}, map[string]openAPISchema{"secret_id": textSchema("The ID of the secret"),
		"client_id":    textSchema("The client ID, for a directory that takes client credentials"),
		"secret":       {Type: "string", Format: "password", Sensitive: true, Description: "The secret, in this first answer only: the bearer token of the directory, or its client secret"},
		"secret_shown": flagSchema("False for a replay, whose answer has no secret: end this one and make a new one")})
	group := objectSchema([]string{"group_id", "name", "people", "roles"}, map[string]openAPISchema{"group_id": textSchema("The ID of the group here"), "name": textSchema("The name that the directory gives it"),
		"people": countSchema("The people of the group"), "roles": d.roles})
	user := objectSchema([]string{"user_id", "user_name", "state"}, map[string]openAPISchema{"user_id": textSchema("The ID of the person here"), "user_name": textSchema("The user name that the directory gives them"),
		"name": textSchema("Their name, when the directory sends one"), "state": choiceSchema("waiting: may come in and did not yet. bound: came in. off: may not", "bound", "off", "waiting"), "account": d.account})
	const (
		id          = "The ID of the secret"
		noDirectory = "problem code directory.not_found, the tenant has no directory, or not this secret or group"
		lastAdmin   = "Conflict: problem code member.last_admin, the tenant would have no administrator and no backup person"
	)
	paged := func(op openAPIOperation) openAPIOperation {
		op.Parameters = []openAPIParam{{Name: "limit", In: "query", Description: "The most items of the page, at most 200", Schema: openAPISchema{Type: "integer", Format: "int32"}},
			{Name: "cursor", In: "query", Description: "The next_cursor of the page before", Schema: openAPISchema{Type: "string"}}}
		return op
	}
	members := objectSchema([]string{"members"}, map[string]openAPISchema{"members": choiceSchema("What comes of the members who came by the directory. There is no default", "keep", "remove")})
	ended := objectSchema([]string{"directory_id", "members"}, map[string]openAPISchema{"directory_id": textSchema("The ID of the connection"), "members": members.Properties["members"]})
	mapped := objectSchema([]string{"group_id", "roles"}, map[string]openAPISchema{"group_id": textSchema("The ID of the group"),
		"roles": listSchema(choiceSchema("", append([]string{d.admin}, roles...)...), "The roles that the group gives its people, or none")})
	add := func(path, method string, op openAPIOperation) {
		if tenant[d.base+path] == nil {
			tenant[d.base+path] = map[string]openAPIOperation{}
		}
		tenant[d.base+path][method] = op
	}
	add(tenancy.DirectoryPath, "get", d.operation("Read the directory of the tenant", "getTenantDirectory", false, "200", directory, map[string]string{"404": noDirectory}))
	add(tenancy.DirectoryPath, "post", d.change(d.operation("Connect the directory of the company of the caller by SCIM 2.0", "connectTenantDirectory", true, "201", directory, map[string]string{
		"409": "Conflict: problem code directory.exists, the tenant has one, or directory.sign_in, the sign-in of the caller is of no company"}), &switches))
	add(tenancy.SetDirectoryPath, "post", d.change(d.operation("Set the switches of the directory; one that the body leaves out stays", "setTenantDirectory", true, "200", directory, map[string]string{
		"404": noDirectory, "409": lastAdmin}), &switches))
	add(tenancy.EndDirectoryPath, "post", d.change(d.operation("End the directory, with each name and secret of it", "endTenantDirectory", true, "200", ended, map[string]string{"404": noDirectory,
		"409": lastAdmin + ", or directory.limit, it has more members to remove than one request takes"}), &members))
	add(tenancy.DirectorySecretsPath, "post", d.change(d.operation("Make a secret of the directory", "makeTenantDirectorySecret", true, "201", made, map[string]string{"404": noDirectory,
		"409": "Conflict: problem code directory.limit, it has two secrets, enough to change one with no gap"}), nil))
	add(tenancy.EndDirectorySecretPath, "post", withID(d.change(d.operation("End a secret of the directory", "endTenantDirectorySecret", false, "200",
		objectSchema([]string{"secret_id"}, map[string]openAPISchema{"secret_id": textSchema(id)}), map[string]string{"404": noDirectory}), nil), id))
	add(tenancy.DirectoryUsersPath, "get", paged(d.operation("List the people whom the directory sent", "listTenantDirectoryUsers", false, "200", d.page(user), map[string]string{"404": noDirectory})))
	add(tenancy.DirectoryGroupsPath, "get", paged(d.operation("List the groups that the directory sent", "listTenantDirectoryGroups", false, "200", d.page(group), map[string]string{"404": noDirectory})))
	add(tenancy.DirectoryGroupRolesPath, "post", d.change(d.operation("Set the roles that a group of the directory gives its people", "setTenantDirectoryGroupRoles", true, "200", group, map[string]string{
		"404": noDirectory, "409": lastAdmin + ", or directory.admin_role, the switch gives_admin is off"}), &mapped))

	backups := listSchema(textSchema("An account of a member"), "At most 2 members, in order")
	standing := objectSchema([]string{"administrators", "backups", "warnings"}, map[string]openAPISchema{"administrators": countSchema("How many administrators the tenant has"), "backups": backups,
		"warnings": listSchema(choiceSchema("", "admin_claim", "no_administrator", "no_backup", "one_administrator"), "What an app should warn the members of")})
	named := objectSchema([]string{"accounts"}, map[string]openAPISchema{"accounts": backups})
	set := objectSchema(standing.Required, maps.Clone(standing.Properties))
	standing.Properties["notices"] = noticesSchema(d)
	if proofs {
		standing.Properties["claims"] = listSchema(objectSchema([]string{"claim_id", "account", "asked_at"}, map[string]openAPISchema{"claim_id": textSchema("The ID of the claim"), "account": d.account,
			"asked_at": timeSchema("When the person asked"), "seen_at": timeSchema("When their record was seen"), "due_at": timeSchema("When they become the administrator")}),
			"The members who claim the admin role by a proof of the domain, for a tenant with no administrator")
	}
	add(tenancy.BackupsPath, "get", d.operation("Read how many administrators the tenant has, and who becomes one when none is left", "getTenantBackups", false, "200", standing, nil))
	add(tenancy.BackupsPath, "post", d.change(d.operation("Name at most 2 members who become the administrator, the first one first, when the directory takes the last one", "setTenantBackups", true, "200",
		set, map[string]string{"404": "a named person is no member"}), &named))
}
