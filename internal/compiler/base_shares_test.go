package compiler

import (
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/declaration"
)

const sharesBase = `kind: service
name: tuner
archetype: rest-crud
language: go
authorization: {provider: spicedb, schema_path: schema.zed, subject_from_identity: user}
tenancy: {kind: pooled, key: tenant_id, guests: {permission: see_guests}}
entities:
  - name: Engagement
    resource_type: engagement
    shares: {partner: {given_by: manage}, reader: {given_by: none}}
    fields:
      - {name: title, type: string}
`

func TestBaseShares(t *testing.T) {
	t.Parallel()
	shareFaultsOf := func(t *testing.T, head string) []BaseFault {
		t.Helper()
		got, err := CheckBase(BaseSource{Ref: "main", Commit: "c0ffee", Declaration: []byte(sharesBase), Record: recordFor([]byte(sharesBase))}, parseHead(t, head))
		if err != nil {
			t.Fatal(err)
		}
		var of []BaseFault
		for _, fault := range got.Faults {
			if fault.Rule == GuestsRule {
				of = append(of, fault)
			}
		}
		return of
	}
	t.Run("ST-DECL-INV133-T A head that takes a share away which people can hold is refused, with the release before to write", func(t *testing.T) {
		t.Parallel()
		got := shareFaultsOf(t, strings.Replace(sharesBase, "partner: {given_by: manage}, ", "", 1))
		if len(got) != 1 || got[0].Entity != "Engagement" || !strings.Contains(got[0].Message, "shares: {partner: {given_by: none}}") {
			t.Errorf("want one fault that names the share partner, got %+v", got)
		}
	})
	t.Run("ST-DECL-INV133-T A share that the base gives to nobody can go, and a share can stop to be given", func(t *testing.T) {
		t.Parallel()
		if got := shareFaultsOf(t, strings.Replace(sharesBase, "partner: {given_by: manage}, reader: {given_by: none}", "partner: {given_by: none}", 1)); len(got) != 0 {
			t.Errorf("want no fault, got %+v", got)
		}
	})
	t.Run("ST-DECL-EN32 stego validate refuses guests in a service whose archetype has no part that serves them", func(t *testing.T) {
		t.Parallel()
		for _, fault := range declaration.ValidateComposition(parseHead(t, sharesBase), declaration.Facts{GuestsUnserved: true}) {
			if fault.Path == "tenancy.guests" && strings.Contains(fault.Message, "no part that serves guests") {
				return
			}
		}
		t.Error("want a fault at tenancy.guests")
	})
}
