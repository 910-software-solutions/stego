package compiler

import (
	"fmt"
	"maps"
	"slices"

	"github.com/910-software-solutions/stego/internal/types"
)

// GuestsRule is the rule that a fault of a share of the base names.
const GuestsRule = "ST-DECL-INV133"

// shareFaults refuses a head that takes a share relation away which people can hold (ST-DECL-INV133): the rows and the
// relationships of the share would stay, and nobody could end them. The release before gives the share to nobody, and a
// person with the permission of the guests ends what is left. An entity that is gone or dropped takes its shares with it.
func shareFaults(base, head *types.ServiceDeclaration) []BaseFault {
	var faults []BaseFault
	for _, e := range base.Entities {
		at := slices.IndexFunc(head.Entities, func(h types.Entity) bool { return h.Name == e.Name })
		if at < 0 {
			continue
		}
		for _, relation := range slices.Sorted(maps.Keys(e.Shares)) {
			if _, stays := head.Entities[at].Shares[relation]; stays || e.Shares[relation].GivenBy == types.ShareGivenByNobody {
				continue
			}
			faults = append(faults, BaseFault{Rule: GuestsRule, Entity: e.Name, Message: fmt.Sprintf(
				"the base has the share %s of %s, and the head does not; people can hold it, and nobody could see or end it then. Take it away in two releases: first write shares: {%s: {given_by: %s}}, so nobody gives it any more and a person with the permission of the guests can end what is left, and leave it out in the release after",
				relation, head.Entities[at].WrittenName(), relation, types.ShareGivenByNobody)})
		}
	}
	return faults
}
