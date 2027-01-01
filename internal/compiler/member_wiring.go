package compiler

import (
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/910-software-solutions/stego/internal/declaration"
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// wiredMembers are the declared members of a tenant as the wiring states them (ST-DECL-EN29).
type wiredMembers struct {
	Permission, View string
	// Roles are the declared roles and the admin role, in order.
	Roles              []wiredRole
	Former             []string
	Within, Life, Wait time.Duration
	Proof              string
	Open, Most         int
}

// wiredRole is one role: who gives it, and the roles that reach that permission (declaration.MemberGivers).
type wiredRole struct {
	Name, GivenBy, Label string
	Givers               []string
}

// wireMembers resolves the declared members of service against the schema that the authorization component reads, which
// checking held them to first.
func wireMembers(service *types.ServiceDeclaration, authz gen.Context) (*wiredMembers, error) {
	members, admin := service.Tenancy.Members, service.Tenancy.Provisioning.Admin
	schema, err := declaration.CompileAuthzSchema(service.Authorization.SchemaPath, authz.Inputs[service.Authorization.SchemaPath])
	if err != nil {
		return nil, fmt.Errorf("the members of a tenant need the authorization schema, which tells who may give each role: %w", err)
	}
	wired := &wiredMembers{Permission: members.Permission, View: members.ViewPermission(), Proof: members.RecentSignIn.ProofClaim(), Open: members.Open(), Most: members.Most()}
	if wired.Within, err = time.ParseDuration(members.RecentSignIn.Age()); err != nil {
		return nil, fmt.Errorf("tenancy.members.recent_sign_in.within: %w", err)
	}
	if wired.Life, err = time.ParseDuration(members.Life()); err != nil {
		return nil, fmt.Errorf("tenancy.members.invitation_life: %w", err)
	}
	if wired.Wait, err = time.ParseDuration(members.Wait()); err != nil {
		return nil, fmt.Errorf("tenancy.members.recovery_wait: %w", err)
	}
	for _, name := range slices.Sorted(maps.Keys(members.Roles)) {
		wired.Roles = append(wired.Roles, wiredRole{Name: name, GivenBy: members.GivenBy(name), Label: members.Roles[name].Label, Givers: declaration.MemberGivers(service, schema, name)})
	}
	wired.Roles = append(wired.Roles, wiredRole{Name: admin, GivenBy: members.AdminGivenBy, Givers: declaration.MemberGivers(service, schema, admin)})
	wired.Former = declaration.FormerRoles(service, schema)
	return wired, nil
}
