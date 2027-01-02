package service

import (
	"cmp"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// The settings of the shares of one person: the most shares in one tenant, and the most tenants in which they hold one.
// Each has a default, because the declaration limits what a tenant gives and these two what a person takes.
const (
	PersonSharesSetting = "STEGO_GUEST_SHARES_PER_TENANT"
	ShareTenantsSetting = "STEGO_GUEST_TENANTS"
)

// Guests are the entities whose rows a person can get a share of, also one who is no member of the tenant, and the rules
// of their shares (ST-DECL-EN32).
type Guests struct {
	// Entities are these entities by their permanent ID.
	Entities map[string]command.SharedEntity
	// Permission lists all shares of a tenant and ends each one.
	Permission string
	// Administrator is the permission, or the relation, of an administrator of the tenant, who alone says whether the tenant
	// allows guests (ST-SUP-RC27-OC43). NotInNewTenants tells that a new tenant does not until its administrator says so.
	Administrator   string
	NotInNewTenants bool
	// MaxGuests is the most guests of a tenant, and MaxPeople the most people of one row.
	MaxGuests, MaxPeople int
	// SignInWithin is the most time since the sign-in of a person who shares a row or ends a share of another person, and
	// SignInProof the claim that proves it (ST-SUP-RP13-LC27).
	SignInWithin time.Duration
	SignInProof  authn.SignInProof
	// Life is the life of an invitation to a row, and OpenInvitations the most open ones of a tenant.
	Life            time.Duration
	OpenInvitations int
}

// spec gives what the command runtime needs to know of the shares, in the schema of the tenant list, or nil for a service
// with no guests.
func (g *Guests) spec(schema string) *command.SharesSpec {
	if g == nil {
		return nil
	}
	return &command.SharesSpec{Schema: schema, Entities: g.Entities}
}

// The paths of the routes of the shares after the base path.
const (
	ShareInvitationsPath = "/stego/share-invitations"
	WithdrawSharePath    = ShareInvitationsPath + "/{" + command.InvitationPathValue + "}/withdraw"
	AcceptSharePath      = ShareInvitationsPath + "/accept"
	SharesPath           = "/stego/shares"
	EndSharePath         = SharesPath + "/end"
	LeaveSharePath       = SharesPath + "/leave"
	MySharesPath         = "/stego/my-shares"
	GuestSharingPath     = "/stego/guest-sharing"
)

// mySharesRoute gives the route of the caller's own shares, under the base path of the provisioning.
func (p *Provisioning) mySharesRoute() string {
	return strings.TrimSuffix(p.MyTenantsRoute, MyTenantsPath) + MySharesPath
}

// serve makes the routes of the shares on the command runtime of the provisioning, and fixes the limit of the acceptance.
func (g *Guests) serve(svc *Service) (*command.ShareRoutes, error) {
	recent, err := authn.NewRecentSignIn(g.SignInWithin, g.SignInProof, svc.parts.ProblemType)
	if err != nil {
		return nil, fmt.Errorf("service: the sign-in of who shares a row: %w", err)
	}
	limits := tenant.ShareLimits{Guests: g.MaxGuests, RowPeople: g.MaxPeople}
	if limits.PersonShares, err = shareSetting(PersonSharesSetting, tenant.DefaultPersonShares, tenant.MaxPersonShares); err != nil {
		return nil, err
	}
	if limits.Tenants, err = shareSetting(ShareTenantsSetting, tenant.DefaultShareTenants, tenant.MaxShareTenants); err != nil {
		return nil, err
	}
	p := svc.parts.Provisioning
	routes, err := command.ServeShares(svc.tenants.rt, command.ShareRoutesSpec{ResourceType: p.ResourceType, SubjectType: svc.parts.SubjectType, Permission: g.Permission, Administrator: g.Administrator,
		Shares: g.spec(svc.parts.Workers.TenantSchema), Limits: limits, OpenInvitations: g.OpenInvitations, Life: g.Life, Recent: recent,
		Accounts: svc.accounts, Members: svc.tenants.members, Cursors: svc.queries})
	if err != nil {
		return nil, err
	}
	return routes, svc.door.fixAccept("accept-share", p.memberRoute(AcceptSharePath))
}

// shareSetting reads the limit name, from 1 to most, or gives preset with no value.
func shareSetting(name string, preset, most int) (int, error) {
	value := cmp.Or(os.Getenv(name), strconv.Itoa(preset))
	number, err := strconv.Atoi(value)
	if err != nil || number < 1 || number > most || strconv.Itoa(number) != value {
		return 0, settingError(name, fmt.Sprintf("must be a whole number from 1 to %d", most))
	}
	return number, nil
}

// ShareRoute gives the handler of one operation of the shares, by its name in the operation-to-permission table, which the
// generated code registers at the route of that entry, or nil for another operation and for a service with no guests.
func (svc *Service) ShareRoute(operation string) http.Handler {
	if svc.tenants == nil || svc.tenants.shares == nil {
		return nil
	}
	shares := svc.tenants.shares
	switch operation {
	case command.ShareRowCommand:
		return shares.Invite
	case command.WithdrawShareCommand:
		return shares.Withdraw
	case command.AcceptShareCommand:
		return shares.Accept
	case command.ListSharesCommand:
		return shares.List
	case command.EndShareCommand:
		return shares.End
	case command.LeaveShareCommand:
		return shares.Leave
	case command.MySharesCommand:
		return shares.Mine
	case command.GetGuestSharingCommand:
		return shares.GuestSharing
	case command.SetGuestSharingCommand:
		return shares.SetGuestSharing
	}
	return nil
}
