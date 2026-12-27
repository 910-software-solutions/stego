package command

import (
	"errors"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

func TestAdminIssuer(t *testing.T) {
	t.Run("ST-SUP-RP14-LC24-T06 A first administrator with no issuer is refused when the service trusts more than one", func(t *testing.T) {
		const one, two = "https://one.example", "https://two.example"
		spec := func(issuers ...string) TenantSpec {
			return TenantSpec{Action: tenant.ProvisionAction, SubjectType: "user", AdminRelation: "admin", TrustedIssuers: issuers}
		}
		if admins, err := spec(one).adminsOf([]Admin{{Subject: "ann"}}, true); err != nil || admins == nil {
			t.Errorf("one issuer gave %v, want the person of it", err)
		}
		if _, err := spec(one, two).adminsOf([]Admin{{Subject: "ann"}}, true); !errors.Is(err, errAdmins) {
			t.Errorf("two issuers gave %v, want the refusal", err)
		}
		if admins, err := spec(one, two).adminsOf([]Admin{{Subject: "ann", Issuer: two}, {Subject: "ann", Issuer: one}}, true); err != nil || admins == nil {
			t.Errorf("one subject at each issuer gave %v, want two persons", err)
		}
	})
}
