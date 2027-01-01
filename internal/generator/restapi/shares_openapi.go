package restapi

import (
	"maps"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/generator/tenancy"
	"github.com/910-software-solutions/stego/internal/types"
)

// shareTag is the tag of the operations of the shares in the document.
const shareTag = "shares"

// shareOperations gives the operations with which a person shares one row, accepts a share, lists and ends shares, and
// says whether the tenant allows guests, by
// their path, for a service that declares tenancy.guests. tenant are those of the tenant that Stego-Tenant selects, and
// own the two that the tenant check exempts: who accepts may belong to no tenant yet, and the caller's own shares are of
// each tenant.
func shareOperations(basePath string, g *types.TenantGuests, entities []types.Entity) (tenant, own map[string]map[string]openAPIOperation) {
	if g == nil {
		return nil, nil
	}
	base := strings.TrimSuffix(basePath, "/")
	var shared []string
	relations, given := map[string]bool{}, map[string]bool{}
	for _, e := range entities {
		if len(e.Shares) > 0 {
			shared = append(shared, e.Name)
		}
		for relation, share := range e.Shares {
			relations[relation] = true
			if share.GivenBy != types.ShareGivenByNobody {
				given[relation] = true
			}
		}
	}
	slices.Sort(shared)
	text := func(description string) openAPISchema { return openAPISchema{Type: "string", Description: description} }
	id := func(description string) openAPISchema {
		return openAPISchema{Type: "string", Format: "uuid", Description: description}
	}
	at := func(description string) openAPISchema {
		return openAPISchema{Type: "string", Format: "date-time", Description: description}
	}
	object := func(required []string, properties map[string]openAPISchema) openAPISchema {
		return openAPISchema{Type: "object", Required: required, Properties: properties}
	}
	list := func(items openAPISchema) openAPISchema { return openAPISchema{Type: "array", Items: &items} }
	members := map[string]openAPISchema{"entity": {Type: "string", Enum: shared, Description: "The entity of the row"}, "id": id("The ID of the row"),
		"as": {Type: "string", Enum: slices.Sorted(maps.Keys(relations)), Description: "What the person gets on the row: one of the shares of the entity"}}
	share := object([]string{"entity", "id", "as"}, members)
	// A share that nobody gives any more can still be ended.
	asked := maps.Clone(members)
	asked["as"] = openAPISchema{Type: "string", Enum: slices.Sorted(maps.Keys(given)), Description: "What the person gets on the row: one of the shares of the entity"}
	asking := object([]string{"entity", "id", "as"}, asked)
	account := id("The account of the person, which the list of shares gives")
	invitation := id("The ID of the invitation, which opens nothing")
	next := text("The cursor of the next page, when there is one")
	secret := openAPISchema{Type: "string", Format: "password", Sensitive: true, Description: "The secret of the invitation, in this first answer only. The app puts it in the part of a link after #, and gives the link to one person"}
	invited := object([]string{"invitation_id", "share", "expires_at", "secret_shown"}, map[string]openAPISchema{"invitation_id": invitation, "share": share, "expires_at": at("The end of the invitation"),
		"secret": secret, "secret_shown": {Type: "boolean", Description: "False for a replay, whose answer has no secret: withdraw this invitation and make a new one"}})
	open := object([]string{"invitation_id", "share", "inviter", "made_at", "expires_at"}, map[string]openAPISchema{"invitation_id": invitation, "share": share,
		"inviter": id("The account of the member who made it"), "made_at": at("The time of the invitation"), "expires_at": at("The end of the invitation")})
	item := object([]string{"share", "account", "guest", "invitation_id", "shared_at"}, map[string]openAPISchema{"share": share, "account": account,
		"guest": {Type: "boolean", Description: "True for a person who is no member of the tenant"}, "invitation_id": invitation, "shared_at": at("The time when the person accepted")})
	page := object([]string{"items"}, map[string]openAPISchema{"items": list(item), "invitations": list(open), "next_cursor": next})
	answer := object([]string{"tenant_id", "share"}, map[string]openAPISchema{"tenant_id": text("The tenant of the row, a value of the header " + tenantHeader), "share": share})
	mine := object([]string{"tenant_id", "share", "shared_at"}, map[string]openAPISchema{"tenant_id": text("The tenant of the row, a value of the header " + tenantHeader), "share": share, "shared_at": at("The time when the caller accepted")})
	ended := maps.Clone(members)
	ended["account"] = account
	ending := object([]string{"entity", "id", "as", "account"}, ended)
	paged := []openAPIParam{{Name: "limit", In: "query", Description: "The most shares of the page, at most 200", Schema: openAPISchema{Type: "integer", Format: "int32"}},
		{Name: "cursor", In: "query", Description: "The next_cursor of the page before", Schema: openAPISchema{Type: "string"}}}
	noShare := map[string]string{"404": "the person has no such share"}

	withdraw := peopleChange(peopleOperation(shareTag, "End an open invitation to a row", "withdrawShareInvitation", false, "200",
		object([]string{"invitation_id"}, map[string]openAPISchema{"invitation_id": invitation}), nil), nil)
	withdraw.Parameters = append([]openAPIParam{{Name: "id", In: "path", Required: true, Description: "The ID of the invitation", Schema: openAPISchema{Type: "string", Format: "uuid"}}}, withdraw.Parameters...)
	shares := peopleOperation(shareTag, "List the shares of one row, or of the tenant, with the open invitations on the first page", "listShares", false, "200", page, nil)
	shares.Parameters = append([]openAPIParam{{Name: "entity", In: "query", Description: "The entity of the row. With neither this nor id, the list has each share of the tenant", Schema: openAPISchema{Type: "string", Enum: shared}},
		{Name: "id", In: "query", Description: "The ID of the row, with entity", Schema: openAPISchema{Type: "string", Format: "uuid"}}}, paged...)
	allowed := openAPISchema{Type: "boolean", Description: "Whether the people of the tenant may share rows with guests"}
	number := func(description string) openAPISchema {
		return openAPISchema{Type: "integer", Format: "int32", Description: description + ". Only an administrator gets it"}
	}
	choice := object([]string{"allowed"}, map[string]openAPISchema{"allowed": allowed, "guests": number("The people with a share who are no members: a change to false takes their access away, and a change to true gives it back"),
		"shares": number("The shares of these people"), "open_invitations": number("The open invitations to rows"), "changed_at": at("The time of the last change, when there was one")})
	choosing := object([]string{"allowed"}, map[string]openAPISchema{"allowed": allowed})
	tenant = map[string]map[string]openAPIOperation{
		base + tenancy.ShareInvitationsPath: {"post": peopleChange(peopleOperation(shareTag, "Share one row with a person by an invitation", "shareRow", true, "201", invited,
			map[string]string{"404": "the row is not there", "409": "Conflict: problem code invitation.limit, the tenant has as many open invitations as it may, or share.guests_not_allowed, the tenant does not allow guests"}), &asking)},
		base + tenancy.WithdrawSharePath: {"post": withdraw},
		base + tenancy.SharesPath:        {"get": shares},
		base + tenancy.EndSharePath:      {"post": peopleChange(peopleOperation(shareTag, "End the share of a person on a row", "endShare", true, "200", answer, maps.Clone(noShare)), &ending)},
		base + tenancy.GuestSharingPath: {"get": peopleOperation(shareTag, "Read whether the tenant allows guests", "getGuestSharing", false, "200", choice, nil),
			"post": peopleChange(peopleOperation(shareTag, "Allow guests in the tenant, or stop it; each share stays stored", "setGuestSharing", true, "200", choice, map[string]string{}), &choosing)},
		base + tenancy.LeaveSharePath: {"post": peopleChange(peopleOperation(shareTag, "End a share of the caller", "leaveShare", false, "200", answer, maps.Clone(noShare)), &share)},
	}
	accept := peopleOperation(shareTag, "Accept an invitation to one row", "acceptShare", false, "200", answer, map[string]string{
		"409": "Conflict: problem code share.exists, the caller has the share already, or share.limit, the row, the tenant or the caller has as many shares as it may; the invitation stays open",
		"429": acceptLimitText})
	accept.Responses["404"] = openAPIResponse{Description: "Not found: problem code invitation.not_valid, the one answer to each secret that gives the caller nothing"}
	accept.Parameters = []openAPIParam{preferParam("wait=N: wait at most N seconds until the grant of the caller is written (RFC 7240)")}
	accept.RequestBody = &openAPIRequestBody{Required: true, Content: jsonContent(object([]string{"secret"}, map[string]openAPISchema{
		"secret": {Type: "string", Format: "password", WriteOnly: true, Sensitive: true, Description: "The secret of the invitation. It goes in the body only, never in a path or a query"}}))}
	own = map[string]map[string]openAPIOperation{base + tenancy.AcceptSharePath: {"post": accept}}
	list200 := peopleOperation(shareTag, "List the shares of the caller in each tenant", "listMyShares", false, "200",
		object([]string{"items"}, map[string]openAPISchema{"items": list(mine), "next_cursor": next}), nil)
	delete(list200.Responses, "404")
	list200.Parameters = paged
	own[base+tenancy.MySharesPath] = map[string]openAPIOperation{"get": list200}
	return tenant, own
}
