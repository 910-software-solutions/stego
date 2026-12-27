package command

import (
	"errors"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

func TestAdminIssuer(t *testing.T) {
	t.Run("ST-SUP-RP14-LC19-T06 A first administrator with no issuer is refused when the service trusts more than one", func(t *testing.T) {
		const one, two = "https://one.example", "https://two.example"
		spec := func(issuers ...string) TenantSpec {
			return TenantSpec{Action: tenant.ProvisionAction, SubjectType: "user", AdminRelation: "admin", TrustedIssuers: issuers}
		}
		if admins, err := spec(one).adminSubjects([]Admin{{Subject: "ann"}}, true, one); err != nil || len(admins) != 1 {
			t.Errorf("one issuer gave %v, %v, want the person of it", admins, err)
		}
		if admins, err := spec(one, two).adminSubjects([]Admin{{Subject: "ann"}}, true, one); !errors.Is(err, errAdmins) {
			t.Errorf("two issuers gave %v, %v, want the refusal", admins, err)
		}
		if admins, err := spec(one, two).adminSubjects([]Admin{{Subject: "ann", Issuer: two}, {Subject: "ann", Issuer: one}}, true, one); err != nil || len(admins) != 2 {
			t.Errorf("one subject at each issuer gave %v, %v, want two persons", admins, err)
		}
	})
}
