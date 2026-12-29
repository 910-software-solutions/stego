package declaration

import (
	"fmt"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/types"
)

// validateAPIBreaks checks each entry of api_breaks (ST-GEN-INV46): it names one field as <Entity>.<field>, one
// operation or one parameter, and gives a reason, and no two entries name the same. The check against the base tells whether the entry
// names a change of the release.
func validateAPIBreaks(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	seen := map[string]bool{}
	for i, entry := range service.APIBreaks {
		fault := func(message string) {
			faults = append(faults, ValidationError{Category: "service", Rule: "api-break", Path: fmt.Sprintf("api_breaks[%d]", i), Found: entry.Subject(), Message: message})
		}
		entity, name, dotted := strings.Cut(entry.Field, ".")
		switch {
		case len(slices.DeleteFunc([]string{entry.Field, entry.Operation, entry.Parameter}, func(name string) bool { return name == "" })) != 1:
			fault("an entry of api_breaks names one field, one operation or one parameter")
		case entry.Field != "" && (!dotted || entity == "" || name == ""):
			fault("the field of an entry of api_breaks is <Entity>.<field>, or <message>.<field> with the full name of a protobuf message")
		case strings.TrimSpace(entry.Reason) == "":
			fault("an entry of api_breaks gives the reason why the change cannot wait for the end of the API version")
		case seen[entry.Subject()]:
			fault("two entries of api_breaks name the same field, operation or parameter")
		}
		seen[entry.Subject()] = true
	}
	return faults
}
