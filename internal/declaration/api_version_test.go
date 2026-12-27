package declaration

import (
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/types"
)

func TestValidateAPIBreaks(t *testing.T) {
	good := types.APIBreak{Field: "Customer.fax", Reason: "it shows a private number"}
	for _, c := range []struct {
		name   string
		breaks []types.APIBreak
		says   string
	}{
		{"a field, a field of a message, an operation and a parameter", []types.APIBreak{good, {Parameter: "Stego-Tenant", Reason: "r"}, {Field: "shop.v1.Line.name", Reason: "r"}, {Operation: "DELETE /api/shop/v1/orders/{id}", Reason: "r"}}, ""},
		{"neither a field nor an operation", []types.APIBreak{{Reason: "r"}}, "names one field, one operation or one parameter"},
		{"a field and an operation", []types.APIBreak{{Field: "Customer.fax", Operation: "GET /x", Reason: "r"}}, "names one field, one operation or one parameter"},
		{"a field and a parameter", []types.APIBreak{{Field: "Customer.fax", Parameter: "Stego-Tenant", Reason: "r"}}, "names one field, one operation or one parameter"},
		{"an operation and a parameter", []types.APIBreak{{Operation: "GET /x", Parameter: "Stego-Tenant", Reason: "r"}}, "names one field, one operation or one parameter"},
		{"the same parameter twice", []types.APIBreak{{Parameter: "Stego-Tenant", Reason: "r"}, {Parameter: "Stego-Tenant", Reason: "s"}}, "name the same"},
		{"a field with no entity", []types.APIBreak{{Field: "fax", Reason: "r"}}, "<Entity>.<field>"},
		{"no reason", []types.APIBreak{{Field: "Customer.fax", Reason: " "}}, "gives the reason"},
		{"the same field twice", []types.APIBreak{good, {Field: "Customer.fax", Reason: "another"}}, "name the same"},
	} {
		t.Run("ST-GEN-INV46-T "+c.name, func(t *testing.T) {
			faults := validateAPIBreaks(&types.ServiceDeclaration{APIBreaks: c.breaks})
			if c.says == "" {
				if len(faults) != 0 {
					t.Fatalf("got %+v, want no fault", faults)
				}
				return
			}
			if len(faults) != 1 || faults[0].Rule != "api-break" || !strings.Contains(faults[0].Message, c.says) {
				t.Fatalf("got %+v, want one api-break fault that says %q", faults, c.says)
			}
		})
	}
}
