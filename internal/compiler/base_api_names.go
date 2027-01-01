package compiler

import (
	"fmt"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// APINamesRule and APIAddressRule are the rules that a fault of a name of a field, and of an entity, that leaves the API in
// one major version names.
const (
	APINamesRule   = "ST-SUP-RC20-OC73"
	APIAddressRule = "ST-SUP-RC20-OC77"
)

// apiNameFaults refuses a head whose API no longer shows a name of a field or of an entity that the API of the base shows in the same
// major version: a client that knows only that name would break (ST-SUP-RC20-OC73, ST-SUP-RC20-OC77). It gives the line that keeps the
// name. A field that leaves the API whole is not named here.
func apiNameFaults(base, head *types.ServiceDeclaration) []BaseFault {
	was, _ := gen.MajorVersion(base.BasePath)
	now, _ := gen.MajorVersion(head.BasePath)
	if was != now {
		return nil
	}
	served := map[string]bool{}
	for _, c := range base.Collections {
		served[c.Entity] = true
	}
	var faults []BaseFault
	for _, e := range base.Entities {
		if !served[e.Name] {
			continue
		}
		after, _ := findStoredEntity(head, e.Name)
		if gone := goneNames(gen.EntityMembers(e, was), gen.EntityMembers(after, now)); len(gone) > 0 && after.Name != "" && after.DroppedBy == "" {
			faults = append(faults, BaseFault{Rule: APIAddressRule, Entity: e.Name, Message: fmt.Sprintf(
				"the API of the base serves the entity %s under the name %s, in the address of its collections and as the kind of its rows, and the head no longer does in the same major version %d; a client that knows only that name would break. Keep it as an old name, which the API serves beside the new one: write old_names: [%s] below the name %s. The next major version of the API can leave it out",
				after.WrittenName(), strings.Join(gone, " and "), now, oldNameLines(gone, now, after.OldNames), after.WrittenName())})
		}
		for _, f := range e.Fields {
			at := slices.IndexFunc(after.Fields, func(h types.Field) bool { return h.Name == f.Name })
			if at < 0 {
				continue
			}
			// A field that this version of the API no longer shows at all is no change of a name.
			shown := gen.APIMembers(after.Fields[at], now)
			gone := goneNames(gen.APIMembers(f, was), shown)
			if len(gone) == 0 || len(shown) == 0 {
				continue
			}
			faults = append(faults, BaseFault{Rule: APINamesRule, Entity: e.Name, Field: f.Name, Message: fmt.Sprintf(
				"the API of the base shows %s for the field %s of %s, and the head no longer does in the same major version %d; a client that knows only that name would break. Keep it as an old name, which the API serves beside the new one: write old_names: [%s] on the line of %s. The next major version of the API can leave it out",
				strings.Join(gone, " and "), after.Fields[at].WrittenName(), after.WrittenName(), now, oldNameLines(gone, now, after.Fields[at].OldNames), after.Fields[at].WrittenName())})
		}
	}
	return faults
}

// goneNames gives the names of was that now does not hold.
func goneNames(was, now []gen.APIMember) []string {
	var gone []string
	for _, name := range was {
		if !slices.ContainsFunc(now, func(m gen.APIMember) bool { return m.Name == name.Name }) {
			gone = append(gone, name.Name)
		}
	}
	return gone
}

// oldNameLines gives the items of old_names that keep the gone names beside the old ones that the head has.
func oldNameLines(gone []string, version int, old []types.OldName) string {
	var lines []string
	for _, name := range gone {
		lines = append(lines, fmt.Sprintf("{name: %s, last_version: %d}", name, version))
	}
	for _, o := range old {
		if !slices.Contains(gone, o.Name) {
			lines = append(lines, fmt.Sprintf("{name: %s, last_version: %d}", o.Name, o.LastVersion))
		}
	}
	return strings.Join(lines, ", ")
}
