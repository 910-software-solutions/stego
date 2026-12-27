package compiler

import (
	"fmt"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// APINamesRule is the rule that a fault of a name that leaves the API in one major version names.
const APINamesRule = "ST-SUP-RC20-OC73"

// apiNameFaults refuses a head whose API no longer shows a name of a field that the API of the base shows in the same
// major version: a client that knows only that name would break (ST-SUP-RC20-OC73). It gives the line that keeps the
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
		for _, f := range e.Fields {
			at := slices.IndexFunc(after.Fields, func(h types.Field) bool { return h.Name == f.Name })
			if at < 0 {
				continue
			}
			names := gen.APIMembers(f, was)
			var gone []string
			shown := gen.APIMembers(after.Fields[at], now)
			for _, name := range names {
				if !slices.ContainsFunc(shown, func(m gen.APIMember) bool { return m.Name == name.Name }) {
					gone = append(gone, name.Name)
				}
			}
			if len(gone) == 0 || len(shown) == 0 {
				continue
			}
			lines := make([]string, len(gone))
			for i, name := range gone {
				lines[i] = fmt.Sprintf("{name: %s, last_version: %d}", name, now)
			}
			for _, old := range after.Fields[at].OldNames {
				lines = append(lines, fmt.Sprintf("{name: %s, last_version: %d}", old.Name, old.LastVersion))
			}
			faults = append(faults, BaseFault{Rule: APINamesRule, Entity: e.Name, Field: f.Name, Message: fmt.Sprintf(
				"the API of the base shows %s for the field %s of %s, and the head no longer does in the same major version %d; a client that knows only that name would break. Keep it as an old name, which the API serves beside the new one: write old_names: [%s] on the line of %s. The next major version of the API can leave it out",
				strings.Join(gone, " and "), after.Fields[at].WrittenName(), after.WrittenName(), now, strings.Join(lines, ", "), after.Fields[at].WrittenName())})
		}
	}
	return faults
}
