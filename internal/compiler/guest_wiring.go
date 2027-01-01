package compiler

import (
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/910-software-solutions/stego/internal/generator/command"
	"github.com/910-software-solutions/stego/internal/generator/follows"
	"github.com/910-software-solutions/stego/internal/types"
)

// wiredGuests are the declared guests of a tenant and the entities with shares as the wiring states them (ST-DECL-EN32).
type wiredGuests struct {
	Permission string
	// Administrator decides who says whether a tenant allows guests, and NotInNewTenants that a new one does not.
	Administrator        string
	NotInNewTenants      bool
	Entities             []wiredShares
	MaxGuests, MaxPeople int
	Within, Life         time.Duration
	Proof                string
	Open                 int
}

// wiredShares are the shares of one entity: each relation, the permission of each one that a person can still give, and
// the statement that locks a row against its delete.
type wiredShares struct {
	ID, ResourceType, LockRow, Marks string
	Relations                        []string
	Gives                            []wiredRole
}

// wireGuests resolves the declared guests of service, which checking held to the schema first.
func wireGuests(service *types.ServiceDeclaration) (*wiredGuests, error) {
	guests := service.Tenancy.Guests
	wired := &wiredGuests{Permission: guests.Permission, MaxGuests: guests.Guests(), MaxPeople: guests.People(), Proof: guests.RecentSignIn.ProofClaim(), Open: guests.Open(),
		Administrator: types.TenantAdministrator(service.Tenancy.Provisioning, service.Tenancy.Members), NotInNewTenants: guests.InNewTenants() == types.GuestsNotAllowed}
	var err error
	if wired.Within, err = time.ParseDuration(guests.RecentSignIn.Age()); err != nil {
		return nil, fmt.Errorf("tenancy.guests.recent_sign_in.within: %w", err)
	}
	if wired.Life, err = time.ParseDuration(guests.Life()); err != nil {
		return nil, fmt.Errorf("tenancy.guests.invitation_life: %w", err)
	}
	key := service.Tenancy.Key
	if key == "" {
		key = types.DefaultTenantKey
	}
	rows := follows.New(service.Entities, key)
	for _, e := range service.Entities {
		if len(e.Shares) == 0 {
			continue
		}
		shares := wiredShares{ID: e.Name, ResourceType: e.ResourceType, Relations: slices.Sorted(maps.Keys(e.Shares)),
			// A row that is removed, or that follows one that is removed or in the trash, is not there (ST-SUP-RP10-LC79).
			LockRow: fmt.Sprintf(`SELECT 1 FROM "public".%s WHERE %s = $1 AND "id" = $2::uuid%s FOR KEY SHARE`, quoteName(command.TableName(e.Name)), quoteName(key), rows.Live(e.Name, "")),
			Marks:   command.MarksOf(e, key)}
		for _, relation := range shares.Relations {
			if by := e.Shares[relation].GivenBy; by != types.ShareGivenByNobody {
				shares.Gives = append(shares.Gives, wiredRole{Name: relation, GivenBy: by})
			}
		}
		wired.Entities = append(wired.Entities, shares)
	}
	return wired, nil
}
